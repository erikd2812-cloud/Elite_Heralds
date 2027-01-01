import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import type { PoolClient } from "pg";

export type AuthActionPurpose = "EMAIL_VERIFICATION" | "PASSWORD_RESET" | "EMAIL_CHANGE";
export type DeliveryChannel = "EMAIL" | "SMS";

export function assertOutboxEncryptionReady(): void {
  encryptionKey();
}

function encryptionKey(): Buffer {
  const encoded = process.env.OUTBOX_ENCRYPTION_KEY;
  if (!encoded) throw new Error("OUTBOX_ENCRYPTION_KEY is required to queue sensitive delivery.");
  const key = Buffer.from(encoded, "base64");
  if (key.length !== 32) throw new Error("OUTBOX_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  return key;
}

export function encryptOutboxPayload(payload: Record<string, unknown>): {
  ciphertext: Buffer;
  nonce: Buffer;
  authTag: Buffer;
} {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", encryptionKey(), nonce);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), "utf8"),
    cipher.final(),
  ]);
  return { ciphertext, nonce, authTag: cipher.getAuthTag() };
}

export function decryptOutboxPayload(input: {
  ciphertext: Buffer;
  nonce: Buffer;
  authTag: Buffer;
}): Record<string, unknown> {
  const decipher = createDecipheriv("aes-256-gcm", encryptionKey(), input.nonce);
  decipher.setAuthTag(input.authTag);
  const plaintext = Buffer.concat([
    decipher.update(input.ciphertext),
    decipher.final(),
  ]).toString("utf8");
  return JSON.parse(plaintext) as Record<string, unknown>;
}

export async function queueAuthAction(
  client: PoolClient,
  input: {
    userId: string;
    purpose: AuthActionPurpose;
    channel: DeliveryChannel;
    templateKey: string;
    recipient: string;
    expiresInMinutes: number;
    context?: Record<string, unknown>;
  },
): Promise<{ outboxId: string }> {
  if (!Number.isInteger(input.expiresInMinutes) || input.expiresInMinutes < 1 || input.expiresInMinutes > 1440) {
    throw new Error("Auth action expiry must be between 1 and 1440 minutes.");
  }
  const token = randomBytes(32).toString("hex");
  const tokenHash = createHash("sha256").update(token, "utf8").digest("hex");

  await client.query(
    "UPDATE auth_action_tokens SET consumed_at=now() WHERE user_id=$1 AND purpose=$2 AND consumed_at IS NULL",
    [input.userId, input.purpose],
  );
  await client.query(
    "INSERT INTO auth_action_tokens (user_id,purpose,token_hash,expires_at) VALUES ($1,$2,$3,now()+make_interval(mins => $4))",
    [input.userId, input.purpose, tokenHash, input.expiresInMinutes],
  );

  const encrypted = encryptOutboxPayload({
    ...input.context,
    recipient: input.recipient,
    token,
  });
  const outbox = await client.query(
    "INSERT INTO notification_outbox (user_id,channel,template_key,payload_ciphertext,payload_nonce,payload_auth_tag) " +
    "VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
    [input.userId, input.channel, input.templateKey, encrypted.ciphertext, encrypted.nonce, encrypted.authTag],
  );
  const outboxId = outbox.rows[0]?.id;
  if (!outboxId) throw new Error("Notification outbox insert did not return an ID.");
  return { outboxId };
}


export async function queueNotification(
  client: PoolClient,
  input: {
    userId: string;
    channel: DeliveryChannel;
    templateKey: string;
    payload: Record<string, unknown>;
  },
): Promise<string> {
  const encrypted = encryptOutboxPayload(input.payload);
  const result = await client.query(
    "INSERT INTO notification_outbox (user_id,channel,template_key,payload_ciphertext,payload_nonce,payload_auth_tag) " +
    "VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
    [input.userId, input.channel, input.templateKey, encrypted.ciphertext, encrypted.nonce, encrypted.authTag],
  );
  const id = result.rows[0]?.id;
  if (!id) throw new Error("Notification outbox insert did not return an ID.");
  return id;
}
