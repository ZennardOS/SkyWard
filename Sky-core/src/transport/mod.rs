use crate::confirm;
use crate::cover;
use crate::identity::{self, Account};
use crate::messages;
use crate::outbox;
use anyhow::{Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::time::Duration;
use uuid::Uuid;

pub struct RelayClient {
    client: reqwest::Client,
    relay_url: String,
}

impl RelayClient {
    pub fn new(relay_url: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            client,
            relay_url: relay_url.to_string(),
        })
    }

    async fn get_number(&self, account: &Account) -> Result<String> {
        let response = self
            .client
            .get(format!("{}/auth/verification", self.relay_url))
            .query(&[("account_id", account.account_id.as_str())])
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(anyhow!("failed status: {}", response.status()));
        }

        let response = response.json::<VeResponse>().await?;
        Ok(response.number)
    }

    pub async fn send_packet(&self, account: &Account, packet: &TransportPacket) -> Result<()> {
        let number = self.get_number(account).await?;
        let body = serde_json::to_vec(packet)?;
        let sign = sign_relay_auth(account, &number, "/packets", "POST", &body)?;

        let response = self
            .client
            .post(format!("{}/packets", self.relay_url))
            .header("X-Account-ID", &account.account_id)
            .header("X-Public-Key", &account.public_key)
            .header("X-Number", &number)
            .header("X-Signature", &sign)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(anyhow!(
                "response status is not success {}",
                response.status()
            ));
        }

        Ok(())
    }

    pub async fn fetch_packet(&self, account: &Account) -> Result<Vec<TransportPacket>> {
        let number = self.get_number(account).await?;
        let sign = sign_relay_auth(account, &number, "/packets", "GET", &[])?;

        let response: reqwest::Response = self
            .client
            .get(format!("{}/packets", self.relay_url))
            .query(&[("account_id", account.account_id.as_str())])
            .header("X-Public-Key", &account.public_key)
            .header("X-Number", &number)
            .header("X-Signature", &sign)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(anyhow!("relay returned status: {}", response.status()));
        }

        let packets = response.json::<Vec<TransportPacket>>().await?;

        Ok(packets)
    }

    pub async fn ack_packet(&self, account: &Account, packet_id: &str) -> Result<()> {
        let number = self.get_number(account).await?;
        let path = format!("/packets/{}", packet_id);

        let signature = sign_relay_auth(account, &number, &path, "DELETE", &[])?;

        let url = format!("{}{}", self.relay_url, path);

        let response = self
            .client
            .delete(url)
            .query(&[("account_id", account.account_id.as_str())])
            .header("X-Public-Key", &account.public_key)
            .header("X-Number", &number)
            .header("X-Signature", &signature)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(anyhow!("relay returned status: {}", response.status()));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportPacket {
    pub version: u8,
    pub packet_id: String,
    pub receiver_account_id: String,
    pub packet_type: String,
    pub payload: String,
}

#[derive(Debug, Deserialize)]
struct VeResponse {
    number: String,
}

pub fn encode_transport_packet(packet: &TransportPacket) -> Result<String> {
    Ok(serde_json::to_string(packet)?)
}

pub fn decode_transport_packet(payload: &str) -> Result<TransportPacket> {
    Ok(serde_json::from_str(payload)?)
}

pub async fn transporting_packet(
    pool: &SqlitePool,
    account: &Account,
    packet: &TransportPacket,
) -> Result<()> {
    if packet.receiver_account_id != account.account_id {
        return Err(anyhow!("transport packet is addressed to another account!"));
    }
    if packet.version != 1 {
        return Err(anyhow!("unsupported transport version: {}", packet.version));
    }

    match packet.packet_type.as_str() {
        "message" => {
            let signed = cover::decode_signed_cover_message(&packet.payload)?;
            let mut verified = cover::verify_signed_cover(pool, &signed, account).await?;
            let shared = identity::get_secret(pool, account, &verified.sender_account_id).await?;
            let key = identity::get_message_key(&shared)?;
            let plaintext = cover::decrypt_message(&key, &verified.body)?;
            verified.body = plaintext;
            let mut tx = pool.begin().await?;
            let message = messages::incoming_message_saver(&mut tx, account, &verified).await?;

            let delivery = confirm::get_deliver_confirm(&message, account);
            let signed_delivery = confirm::sign_delivery_confirm(&delivery, account)?;
            let encoded_delivery = confirm::encode_signed_delivery_confirm(&signed_delivery)?;

            let delivery_packet = TransportPacket {
                version: 1,
                packet_id: Uuid::new_v4().to_string(),
                receiver_account_id: message.peer_account_id.clone(),
                packet_type: "DeliveryMessage".to_string(),
                payload: encoded_delivery,
            };

            outbox::enqueue(
                &mut tx,
                &account.account_id,
                &message.message_id,
                &delivery_packet,
            )
            .await?;

            tx.commit().await?;
            println!("Type: Incoming message");
            println!("message_id: {}", message.message_id);
            println!("from: {}", message.peer_account_id);
            println!("body: {}", message.body);

            println!("Delivery confirm queued: {}", delivery_packet.packet_id);

            Ok(())
        }
        "DeliveryMessage" => {
            let mut tx = pool.begin().await?;
            let signed = confirm::decode_signed_delivery_confirm(&packet.payload)?;
            let verified = confirm::verify_signed_delivery_confirm(pool, &signed, account).await?;
            let delivery_message =
                confirm::apply_delivery_confirm(&mut tx, account, &verified).await?;
            println!("Type: Delivery message");
            println!("message_id: {}", delivery_message.message_id);
            tx.commit().await?;
            Ok(())
        }

        _ => return Err(anyhow!("unknown packet type")),
    }
}

fn sign_relay_auth(
    account: &Account,
    number: &str,
    path: &str,
    method: &str,
    body: &[u8],
) -> Result<String> {
    let private_key_bytes = STANDARD.decode(&account.private_key)?;
    let private_key_array: [u8; 32] = private_key_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid private key lenght!"))?;

    let private_key = SigningKey::from_bytes(&private_key_array);

    let body_hash = Sha256::digest(body);

    let auth_message = format!(
        "sky-relay-auth-v2\n{}\n{}\n{}\n{}\n{:x}",
        number, method, path, account.account_id, body_hash
    );
    let signature = private_key.sign(auth_message.as_bytes());

    Ok(STANDARD.encode(signature.to_bytes()))
}
