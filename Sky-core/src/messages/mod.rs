use crate::chats::Chat;
use crate::cover::CoverMessage;
use crate::identity::Account;
use anyhow::{Ok, Result, anyhow};
use chrono::Utc;
use sqlx::SqlitePool;
use sqlx::{Sqlite, Transaction};
use uuid::Uuid;

#[derive(Debug)]
pub struct Message {
    pub message_id: String,
    pub chat_id: String,
    pub account_id: String,
    pub peer_account_id: String,
    pub direction: String,
    pub body: String,
    pub delivery_state: String,
    pub created_date: String,
}

pub async fn get_incoming_messages_by_id(
    pool: &SqlitePool,
    account: &Account,
    message_id: &str,
) -> Result<Message> {
    let line = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        ),
    >(
        r#"
            SELECT
                message_id,
                chat_id,
                account_id,
                peer_account_id,
                direction,
                body,
                delivery_state,
                created_date
            FROM
                messages
            WHERE
                account_id = ? AND message_id = ? AND direction = 'incoming'
        "#,
    )
    .bind(&account.account_id)
    .bind(message_id)
    .fetch_one(pool)
    .await?;

    Ok(Message {
        message_id: line.0,
        chat_id: line.1,
        account_id: line.2,
        peer_account_id: line.3,
        direction: line.4,
        body: line.5,
        delivery_state: line.6,
        created_date: line.7,
    })
}

pub async fn incoming_message_saver(
    tx: &mut Transaction<'_, Sqlite>,
    account: &Account,
    cover_message: &CoverMessage,
) -> Result<Message> {
    if account.account_id != cover_message.receiver_account_id {
        return Err(anyhow!("message is addressed to another account!"));
    }

    let chat = sqlx::query_as::<_, (String, String, String, String, String, Option<String>)>(
        r#"
            SELECT
                chat_id,
                account_id,
                contact_id,
                peer_account_id,
                created_date,
                last_message_date
            FROM chats
            WHERE account_id = ? AND peer_account_id = ?
        "#,
    )
    .bind(&account.account_id)
    .bind(&cover_message.sender_account_id)
    .fetch_one(&mut **tx)
    .await
    .map(|line| Chat {
        chat_id: line.0,
        account_id: line.1,
        contact_id: line.2,
        peer_account_id: line.3,
        created_date: line.4,
        last_message_date: line.5,
    })?;

    let already_exists: bool = sqlx::query_scalar(
        r#"
            SELECT EXISTS(
                SELECT 1
                FROM messages
                WHERE message_id = ? AND account_id = ?
            )
        "#,
    )
    .bind(&cover_message.message_id)
    .bind(&account.account_id)
    .fetch_one(&mut **tx)
    .await?;

    if already_exists {
        // return Err(anyhow!(
        //     "message already exists: {}",
        //     cover_message.message_id
        // ));
        let existing = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                String,
                String,
                String,
            ),
        >(
            r#"
            SELECT
            message_id,
            chat_id,
            account_id,
            peer_account_id,
            direction,
            body,
            delivery_state,
            created_date
            FROM messages
            WHERE message_id = ? AND account_id = ?
            "#,
        )
        .bind(&cover_message.message_id)
        .bind(&account.account_id)
        .fetch_one(&mut **tx)
        .await?;

        let message = Message {
            message_id: existing.0,
            chat_id: existing.1,
            account_id: existing.2,
            peer_account_id: existing.3,
            direction: existing.4,
            body: existing.5,
            delivery_state: existing.6,
            created_date: existing.7,
        };
        if message.direction != "incoming" {
            return Err(anyhow!("message has invalid direction!"));
        }
        if message.chat_id != chat.chat_id {
            return Err(anyhow!("message has diff chat_id!"));
        }
        if message.created_date != cover_message.created_date {
            return Err(anyhow!("message has diff date!"));
        }
        if message.peer_account_id != cover_message.sender_account_id {
            return Err(anyhow!("message_id doesn't match with sender!"));
        }
        if message.body != cover_message.body {
            return Err(anyhow!("duplicate message has diff body!"));
        }

        return Ok(message);
    }

    sqlx::query(
        r#"
            INSERT INTO messages (
                message_id,
                chat_id,
                account_id,
                peer_account_id,
                direction,
                body,
                delivery_state,
                created_date
            )
            VALUES (?, ?, ?, ?, 'incoming', ?, 'received', ?)
            ON CONFLICT(message_id) DO NOTHING
        "#,
    )
    .bind(&cover_message.message_id)
    .bind(&chat.chat_id)
    .bind(&account.account_id)
    .bind(&cover_message.sender_account_id)
    .bind(&cover_message.body)
    .bind(&cover_message.created_date)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE chats
        SET last_message_date = ?
        WHERE account_id = ? AND chat_id = ?
        "#,
    )
    .bind(&cover_message.created_date)
    .bind(&account.account_id)
    .bind(&chat.chat_id)
    .execute(&mut **tx)
    .await?;

    Ok(Message {
        message_id: cover_message.message_id.clone(),
        chat_id: chat.chat_id,
        account_id: account.account_id.clone(),
        peer_account_id: cover_message.sender_account_id.clone(),
        direction: "incoming".to_string(),
        body: cover_message.body.clone(),
        delivery_state: "received".to_string(),
        created_date: cover_message.created_date.clone(),
    })
}

pub async fn mark_sent(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    message_id: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE messages
        SET status = 'sent'
        WHERE account_id = ? AND message_id = ? AND direction = 'outgoing' AND delivery_state = 'local'
        ",
    )
    .bind(account_id)
    .bind(message_id)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

pub async fn outgoing_message_saver(
    tx: &mut Transaction<'_, Sqlite>,
    my_account: &Account,
    chat: &Chat,
    body: &str,
) -> Result<Message> {
    let message_id = Uuid::new_v4().to_string();
    let created_date = Utc::now().to_rfc3339();
    let direction = "outgoing";
    let delivery_state = "local";

    sqlx::query(
        r#"
            INSERT INTO messages (
                message_id,
                chat_id,
                account_id,
                peer_account_id,
                direction,
                body,
                delivery_state,
                created_date
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&message_id)
    .bind(&chat.chat_id)
    .bind(&my_account.account_id)
    .bind(&chat.peer_account_id)
    .bind(direction)
    .bind(body)
    .bind(delivery_state)
    .bind(&created_date)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE chats
        SET last_message_date = ?
        WHERE chat_id = ? AND account_id = ?
        "#,
    )
    .bind(&created_date)
    .bind(&chat.chat_id)
    .bind(&my_account.account_id)
    .execute(&mut **tx)
    .await?;

    Ok(Message {
        message_id,
        chat_id: chat.chat_id.clone(),
        account_id: my_account.account_id.clone(),
        peer_account_id: chat.peer_account_id.clone(),
        direction: direction.to_string(),
        body: body.to_string(),
        delivery_state: delivery_state.to_string(),
        created_date,
    })
}

pub async fn list_messages(
    pool: &SqlitePool,
    my_account: &Account,
    chat_id: &str,
) -> Result<Vec<Message>> {
    let lines = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        ),
    >(
        r#"
            SELECT
                message_id,
                chat_id,
                account_id,
                peer_account_id,
                direction,
                body,
                delivery_state,
                created_date
            FROM messages
            WHERE account_id = ? AND chat_id = ?
            ORDER BY created_date
        "#,
    )
    .bind(&my_account.account_id)
    .bind(chat_id)
    .fetch_all(pool)
    .await?;

    let messages: Vec<Message> = lines
        .into_iter()
        .map(|line| Message {
            message_id: line.0,
            chat_id: line.1,
            account_id: line.2,
            peer_account_id: line.3,
            direction: line.4,
            body: line.5,
            delivery_state: line.6,
            created_date: line.7,
        })
        .collect();

    Ok(messages)
}
