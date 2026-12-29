use std::result;

use anyhow::Result;
use sqlx::{Sqlite, SqlitePool, Transaction};

use crate::identity::Account;
use crate::messages;
use crate::transport::{RelayClient, TransportPacket};

pub async fn migrate_delivery_outbox(pool: &SqlitePool) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "
            INSERT INTO outbox (
                account_id,
                message_id,
                packet_type,
                packet_json
            )
            SELECT account_id, message_id, 'DeliveryMessage', packet_json FROM delivery_outbox
        ",
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM delivery_outbox")
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(())
}

pub async fn enqueue(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    message_id: &str,
    packet: &TransportPacket,
) -> Result<()> {
    let packet_json = serde_json::to_string(packet)?;

    let result = sqlx::query(
        "
            INSERT INTO outbox (
                account_id,
                message_id,
                packet_type,
                packet_json
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(account_id, message_id, packet_type) DO NOTHING
        ",
    )
    .bind(account_id)
    .bind(message_id)
    .bind(&packet.packet_type)
    .bind(packet_json)
    .execute(&mut **tx)
    .await?;

    if packet.packet_type == "message" && result.rows_affected() != 1 {
        anyhow::bail!("Outgoing packet already exists!");
    }

    Ok(())
}

pub async fn pending(
    pool: &SqlitePool,
    account_id: &str,
    packet_type: &str,
) -> Result<Vec<(String, TransportPacket)>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "
            SELECT message_id, packet_json
            FROM outbox
            WHERE account_id = ? AND packet_type = ? AND next_attempt_at <= unixepoch()
            ORDER BY rowid, next_attempt_at
            LIMIT 64
        ",
    )
    .bind(account_id)
    .bind(packet_type)
    .fetch_all(pool)
    .await?;

    let mut packets = Vec::new();

    for (message_id, packet_json) in rows {
        let packet: TransportPacket = serde_json::from_str(&packet_json)?;

        packets.push((message_id, packet));
    }

    Ok(packets)
}

pub async fn retry(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    message_id: &str,
    packet_type: &str,
    delay_seconds: i64,
) -> Result<()> {
    sqlx::query(
        "
        UPDATE outbox
        SET attempt_count = attempt_count + 1,
        next_attempt_at = unixepoch() + ?
        WHERE account_id = ? AND message_id = ? AND packet_type = ?
        ",
    )
    .bind(delay_seconds)
    .bind(account_id)
    .bind(message_id)
    .bind(packet_type)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

pub async fn flush_outgoing(
    pool: &SqlitePool,
    account: &Account,
    relay: &RelayClient,
) -> Result<()> {
    let packets = pending(pool, &account.account_id, "message").await?;

    for (message_id, packet) in packets {
        let sent = send_outgoing(pool, account, relay, &message_id, &packet).await?;
        if !sent {
            break;
        }
    }
    Ok(())
}

pub async fn send_outgoing(
    pool: &SqlitePool,
    account: &Account,
    relay: &RelayClient,
    message_id: &str,
    packet: &TransportPacket,
) -> Result<bool> {
    let result = relay.send_packet(account, packet).await;

    let mut tx = pool.begin().await?;

    match result {
        Ok(()) => {
            messages::mark_sent(&mut tx, &account.account_id, message_id).await?;
            retry(&mut tx, &account.account_id, message_id, "message", 300).await?;
            tx.commit().await?;
            println!("Outgoing message: {}", message_id);
            Ok(true)
        }
        Err(error) => {
            retry(&mut tx, &account.account_id, message_id, "message", 15).await?;
            tx.commit().await?;
            eprintln!("Outgoing message error: {} | {}", message_id, error);
            Ok(false)
        }
    }
}

pub async fn remove(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    message_id: &str,
    packet_type: &str,
) -> Result<()> {
    sqlx::query(
        "
            DELETE FROM outbox
            WHERE account_id = ? AND packet_type = ?
            AND message_id = ?
        ",
    )
    .bind(account_id)
    .bind(packet_type)
    .bind(message_id)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

pub async fn flush_outbox(pool: &SqlitePool, account: &Account, relay: &RelayClient) -> Result<()> {
    let packets = pending(pool, &account.account_id, "DeliveryMessage").await?;

    for (message_id, packet) in packets {
        match relay.send_packet(account, &packet).await {
            Ok(()) => {
                let mut tx = pool.begin().await?;
                remove(&mut tx, &account.account_id, &message_id, "DeliveryMessage").await?;
                tx.commit().await?;
                println!("Delivery confirm sent: {}", message_id);
            }
            Err(error) => {
                eprintln!("Delivery confirm postponed: {} | {}", message_id, error);
                break;
            }
        }
    }

    Ok(())
}
