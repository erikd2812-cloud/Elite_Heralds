import type { FastifyInstance } from "fastify";
import argon2 from "argon2";
import { createHash } from "node:crypto";
import { z } from "zod";
import { pool } from "./db.js";
import { assertOutboxEncryptionReady, queueAuthAction } from "./auth-actions.js";

const tokenSchema = z.object({ token: z.string().regex(/^[0-9a-f]{64}$/) });
const recoverySchema = z.object({ contact: z.string().trim().min(5).max(254) });
const passwordSchema = z.string().min(8).max(64)
  .regex(/[A-Z]/, "La contraseña requiere una mayúscula.")
  .regex(/[0-9]/, "La contraseña requiere un número.")
  .regex(/[^\p{L}\p{N}\s]/u, "La contraseña requiere un símbolo.")
  .refine(value => !/\p{Extended_Pictographic}/u.test(value), "No se permiten emojis.");
const resetSchema = tokenSchema.extend({ password: passwordSchema });

function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

export async function registerAuthActionRoutes(app: FastifyInstance): Promise<void> {
  app.post("/v1/auth/email/verify", async (request, reply) => {
    const parsed = tokenSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(404).send({ message: "Enlace de verificación inválido o vencido." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const action = await client.query(
        "SELECT t.id,t.user_id,t.purpose,u.account_status,u.pending_email FROM auth_action_tokens t " +
        "JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.purpose IN ($2,$3) " +
        "AND t.consumed_at IS NULL AND t.expires_at>now() FOR UPDATE OF t,u",
        [hashToken(parsed.data.token), "EMAIL_VERIFICATION", "EMAIL_CHANGE"],
      );
      if (!action.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Enlace de verificación inválido o vencido." });
      }
      const row = action.rows[0] as {
        id: string;
        user_id: string;
        purpose: string;
        account_status: string;
        pending_email: string | null;
      };
      if (row.purpose === "EMAIL_VERIFICATION") {
        if (row.account_status !== "PENDING_VERIFICATION") {
          await client.query("ROLLBACK");
          return reply.code(404).send({ message: "Enlace de verificación inválido o vencido." });
        }
        await client.query(
          "UPDATE users SET email_verified_at=now(),account_status=$2,updated_at=now() WHERE id=$1",
          [row.user_id, "ACTIVE"],
        );
      } else {
        if (row.account_status !== "ACTIVE" || !row.pending_email) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ message: "Enlace de verificación inválido o vencido." });
        }
        await client.query(
          "UPDATE users SET email=pending_email,pending_email=NULL,email_verified_at=now(),updated_at=now() WHERE id=$1",
          [row.user_id],
        );
        await client.query(
          "UPDATE user_profile_change_items SET status='APPROVED',decided_at=now() " +
          "WHERE user_id=$1 AND field_key='EMAIL' AND status='APPROVED_PENDING_VERIFICATION'",
          [row.user_id],
        );
        await client.query(
          "DELETE FROM user_profile_change_requests r WHERE r.user_id=$1 " +
          "AND NOT EXISTS (SELECT 1 FROM user_profile_change_items i WHERE i.request_id=r.id " +
          "AND i.status IN ('PENDING','APPROVED_PENDING_VERIFICATION'))",
          [row.user_id],
        );
      }
      await client.query("UPDATE auth_action_tokens SET consumed_at=now() WHERE id=$1", [row.id]);
      await client.query("COMMIT");
      return reply.send({
        status: row.purpose === "EMAIL_VERIFICATION" ? "ACTIVE" : "EMAIL_UPDATED",
        message: row.purpose === "EMAIL_VERIFICATION" ? "Correo verificado. La cuenta está habilitada." : "El nuevo correo fue verificado y actualizado.",
      });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(500).send({ message: "No fue posible verificar el correo." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/auth/password/recovery", async (request, reply) => {
    try {
      assertOutboxEncryptionReady();
    } catch {
      return reply.code(503).send({ message: "El servicio de recuperación no está disponible temporalmente." });
    }
    const parsed = recoverySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(202).send({ message: "Si la cuenta existe y puede recuperarse, se enviarán instrucciones." });
    const contact = parsed.data.contact;
    const channel = contact.includes("@") ? "EMAIL" : "SMS";
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const account = await client.query(
        "SELECT id,email,phone FROM users WHERE (lower(email)=lower($1) OR phone=$1) " +
        "AND account_status=$2 AND email_verified_at IS NOT NULL LIMIT 2 FOR UPDATE",
        [contact, "ACTIVE"],
      );
      if (account.rowCount === 1) {
        const row = account.rows[0] as { id: string; email: string; phone: string };
        const recipient = channel === "EMAIL" ? row.email : row.phone;
        await queueAuthAction(client, {
          userId: row.id,
          purpose: "PASSWORD_RESET",
          channel,
          templateKey: channel === "EMAIL" ? "PASSWORD_RESET_EMAIL" : "PASSWORD_RESET_SMS",
          recipient,
          expiresInMinutes: 15,
          context: { product: "ELITE HERALDS" },
        });
      }
      await client.query("COMMIT");
      return reply.code(202).send({ message: "Si la cuenta existe y puede recuperarse, se enviarán instrucciones." });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(503).send({ message: "El servicio de recuperación no está disponible temporalmente." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/auth/password/reset", async (request, reply) => {
    const parsed = resetSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "La contraseña no cumple los requisitos." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const action = await client.query(
        "SELECT t.id,t.user_id FROM auth_action_tokens t JOIN users u ON u.id=t.user_id " +
        "WHERE t.token_hash=$1 AND t.purpose=$2 AND t.consumed_at IS NULL AND t.expires_at>now() " +
        "AND u.account_status=$3 AND u.email_verified_at IS NOT NULL FOR UPDATE OF t,u",
        [hashToken(parsed.data.token), "PASSWORD_RESET", "ACTIVE"],
      );
      if (!action.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Enlace de recuperación inválido o vencido." });
      }
      const passwordHash = await argon2.hash(parsed.data.password, { type: argon2.argon2id });
      await client.query(
        "UPDATE user_credentials SET password_hash=$2,updated_at=now() WHERE user_id=$1",
        [action.rows[0].user_id, passwordHash],
      );
      await client.query(
        "UPDATE auth_action_tokens SET consumed_at=now() WHERE user_id=$1 AND purpose=$2 AND consumed_at IS NULL",
        [action.rows[0].user_id, "PASSWORD_RESET"],
      );
      await client.query("COMMIT");
      return reply.send({ message: "La contraseña se actualizó correctamente." });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(500).send({ message: "No fue posible actualizar la contraseña." });
    } finally {
      client.release();
    }
  });
}
