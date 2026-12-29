use anyhow::Result;
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

pub async fn connect() -> Result<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect("sqlite://./sky.db?mode=rwc")
        .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS accounts (
            account_id TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL,
            created_date TEXT NOT NULL,
            encryption_public_key TEXT NOT NULL,
            encryption_private_key TEXT NOT NULL
        );
    "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
    CREATE TABLE IF NOT EXISTS contacts (
        contact_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        peer_account_id TEXT NOT NULL,
        peer_public_key TEXT NOT NULL,
        peer_encryption_public_key TEXT NOT NULL,
        nickname TEXT,
        trusted TEXT NOT NULL,
        created_date TEXT NOT NULL,

        UNIQUE(account_id, peer_account_id)
    );
    "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
    CREATE TABLE IF NOT EXISTS chats (
        chat_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        contact_id TEXT NOT NULL,
        peer_account_id TEXT NOT NULL,
        created_date TEXT NOT NULL,
        last_message_date TEXT,

        UNIQUE(account_id, peer_account_id)
    );
"#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS messages (
            message_id TEXT PRIMARY KEY,
            chat_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            peer_account_id TEXT NOT NULL,

            direction TEXT NOT NULL,
            body TEXT NOT NULL,

            delivery_state TEXT NOT NULL,
            created_date TEXT NOT NULL,

            FOREIGN KEY(chat_id) REFERENCES chats(chat_id)
        );
        "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS delivery_outbox (
            account_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            packet_json TEXT NOT NULL,
            PRIMARY KEY (account_id, message_id)
        )
        "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
            CREATE TABLE IF NOT EXISTS outbox (
                account_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                packet_type TEXT NOT NULL,
                packet_json TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account_id, message_id, packet_type)
            )
        "#,
    )
    .execute(&pool)
    .await?;

    crate::outbox::migrate_delivery_outbox(&pool).await?;

    Ok(pool)
}
