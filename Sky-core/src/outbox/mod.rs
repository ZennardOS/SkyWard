use anyhow::Result;
use sqlx::{Sqlite, SqlitePool, Transaction};
use tokio::time::error;

use crate::identity::Account;
use crate::transport::{RelayClient, TransportPacket};

pub async fn enqueue(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    message_id: &str,
    packet: &TransportPacket,
) -> Result<()> {
    let packet_json = serde_json::to_string(packet)?;

    sqlx::query(
        "
            INSERT INTO delivery_outbox (
                account_id,
                message_id,
                packet_json
            )
            VALUES (?, ?, ?)
            ON CONFLICT(account_id, message_id) DO NOTHING
        ",
    )
    .bind(account_id)
    .bind(message_id)
    .bind(packet_json)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

pub async fn pending(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<Vec<(String, TransportPacket)>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "
            SELECT message_id, packet_json
            FROM delivery_outbox
            WHERE account_id = ?
            ORDER BY rowid
            LIMIT 64
        ",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;

    let mut packets = Vec::new();

    for (message_id, packet_json) in rows {
        let packet: TransportPacket = serde_json::from_str(&packet_json)?;

        packets.push((message_id, packet));
    }

    Ok(packets)
}

pub async fn remove(pool: &SqlitePool, account_id: &str, message_id: &str) -> Result<()> {
    sqlx::query(
        "
            DELETE FROM delivery_outbox
            WHERE account_id = ?
            AND message_id = ?
        ",
    )
    .bind(account_id)
    .bind(message_id)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn flush_outbox(pool: &SqlitePool, account: &Account, relay: &RelayClient) -> Result<()> {
    let packets = pending(pool, &account.account_id).await?;

    for (message_id, packet) in packets {
        match relay.send_packet(account, &packet).await {
            Ok(()) => {
                remove(pool, &account.account_id, &message_id).await?;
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
