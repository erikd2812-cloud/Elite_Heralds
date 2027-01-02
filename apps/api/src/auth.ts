import type { FastifyInstance } from "fastify";
import { createHash, randomBytes } from "node:crypto";
import argon2 from "argon2";
import { z } from "zod";
import { pool } from "./db.js";
import { resolveClubDeclaration } from "./registration-organizations.js";

const registerSchema = z.object({
  fullName: z.string().trim().min(3).max(160),
  username: z.string().trim().min(3).max(40).regex(/^[\p{L}\p{N}_.-]+$/u),
  birthDate: z.iso.date(),
  phone: z.string().trim().min(5).max(30),
  email: z.string().trim().email().max(254),
  sex: z.enum(["M", "F"]),
  password: z.string().min(8).max(64)
    .regex(/[A-Z]/, "La contraseña requiere una mayúscula.")
    .regex(/[0-9]/, "La contraseña requiere un número.")
    .regex(/[^\p{L}\p{N}\s]/u, "La contraseña requiere un símbolo.")
    .refine(value => !/\p{Extended_Pictographic}/u.test(value), "No se permiten emojis."),
  clubName: z.string().trim().min(2).max(160).optional(),
  clubLocation: z.string().trim().min(2).max(160).optional(),
  clubsServed: z.array(z.string().trim().min(2).max(160)).max(1, "Solo puedes pertenecer a un Club.").optional(),
  residenceCity: z.string().trim().min(2).max(120).optional(),
  residenceRegion: z.string().trim().min(2).max(120).optional(),
  country: z.string().trim().min(2).max(100),
});

const deleteAccountSchema = z.object({
  confirmation: z.literal("ELIMINAR MI CUENTA"),
  password: z.string().min(8).max(64),
});

const loginSchema = z.object({
  identifier: z.string().trim().min(1).max(254),
  password: z.string().min(1).max(64),
});

function ageAt(dateValue: string): number {
  const [year = 0, month = 0, day = 0] = dateValue.split("-").map(Number);
  const now = new Date();
  let age = now.getUTCFullYear() - year;
  if (now.getUTCMonth() + 1 < month ||
      (now.getUTCMonth() + 1 === month && now.getUTCDate() < day)) age -= 1;
  return age;
}

export async function registerAuthRoutes(app: FastifyInstance): Promise<void> {
  app.post("/v1/auth/register", async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "Datos de registro inválidos.", issues: parsed.error.issues });
    const data = parsed.data;
    const age = ageAt(data.birthDate);
    if (age < 10) {
      return reply.code(400).send({ message: "La edad mínima para registrarse es de 10 años." });
    }

    const isGuide = age >= 16;
    const clubs = isGuide ? (data.clubsServed ?? []) : (data.clubName ? [data.clubName] : []);
    if (isGuide && (!clubs.length || !data.residenceCity || !data.residenceRegion)) {
      return reply.code(400).send({ message: "Para Guías Mayores debes indicar tu Club, ciudad y provincia/estado de residencia." });
    }
    if (!isGuide && (!data.clubName || !data.clubLocation)) {
      return reply.code(400).send({ message: "Para Conquistadores debes indicar el Club y su lugar de residencia." });
    }

    const uniqueClubNames = new Set(clubs.map(name => name.trim().toLocaleLowerCase("en-US")));
    if (uniqueClubNames.size !== clubs.length) {
      return reply.code(400).send({ message: "No puedes declarar el mismo Club más de una vez." });
    }

    const category = isGuide ? "GUIA_MAYOR" : "CONQUISTADOR";
    const normalizedEmail = data.email.trim().toLowerCase();
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const duplicate = await client.query(
        "SELECT id FROM users WHERE lower(email)=lower($1) OR phone=$2 OR lower(username)=lower($3) LIMIT 1",
        [normalizedEmail, data.phone, data.username],
      );
      if (duplicate.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El correo, teléfono o nombre de usuario ya está registrado." });
      }
      const userResult = await client.query(
        `INSERT INTO users (full_name, username, birth_date, phone, email, sex, category, account_status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'PENDING')
         RETURNING id`,
        [data.fullName, data.username, data.birthDate, data.phone, normalizedEmail, data.sex, category],
      );
      const userId = userResult.rows[0].id as string;
      await client.query(
        "INSERT INTO user_profiles (user_id,country,city,region) VALUES ($1,$2,$3,$4)",
        [userId, data.country, isGuide ? data.residenceCity! : data.clubLocation!, isGuide ? data.residenceRegion! : null],
      );
      await client.query(
        "INSERT INTO user_category_history (user_id, previous_category, new_category, change_source) VALUES ($1,NULL,$2,'REGISTRATION')",
        [userId, category],
      );
      const passwordHash = await argon2.hash(data.password, { type: argon2.argon2id });
      await client.query(
        "INSERT INTO user_credentials (user_id, password_hash) VALUES ($1,$2)",
        [userId, passwordHash],
      );
      const applicationResult = await client.query(
        `INSERT INTO registration_applications
          (user_id, declared_club_name, declared_club_location, country, residence_city, residence_region, status)
         VALUES ($1,$2,$3,$4,$5,$6,'PENDING')
         RETURNING id`,
        [
          userId,
          isGuide ? null : data.clubName!,
          isGuide ? null : data.clubLocation!,
          data.country,
          isGuide ? data.residenceCity! : null,
          isGuide ? data.residenceRegion! : null,
        ],
      );
      const applicationId = applicationResult.rows[0].id as string;
      const statusToken = randomBytes(32).toString("hex");
      const statusTokenHash = createHash("sha256").update(statusToken, "utf8").digest("hex");
      await client.query("INSERT INTO registration_status_tokens (application_id, token_hash, expires_at) VALUES ($1, $2, NULL)", [applicationId, statusTokenHash]);

      for (const clubName of clubs) {
        await resolveClubDeclaration(
          client,
          applicationId,
          clubName,
          data.country,
          isGuide ? null : data.clubLocation!,
        );
      }

      await client.query("COMMIT");
      return reply.code(201).send({ status: "PENDING", message: "Solicitud de registro enviada para revisión.", applicationReference: applicationId, statusToken });
    } catch (error) {
      await client.query("ROLLBACK");
      const databaseError = error as { code?: string; constraint?: string };
      if (databaseError.code === "23505") {
        return reply.code(409).send({
          message: databaseError.constraint === "registration_club_declarations_unique_name"
            ? "La solicitud contiene declaraciones de Club duplicadas."
            : "El correo, teléfono, usuario o una declaración ya está registrada.",
        });
      }
      request.log.error(error);
      return reply.code(500).send({ message: "No fue posible completar el registro." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/auth/login", async (request, reply) => {
    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "Credenciales inválidas." });
    const identifier = parsed.data.identifier.trim();
    const result = await pool.query(
      `SELECT u.id, u.account_status, c.password_hash
       FROM users u JOIN user_credentials c ON c.user_id = u.id
       WHERE lower(u.email)=lower($1) OR u.phone=$1 OR lower(u.username)=lower($1) OR lower(u.full_name)=lower($1)
       LIMIT 2`,
      [identifier],
    );
    if (result.rowCount !== 1) return reply.code(401).send({ message: "Identificador o contraseña incorrectos." });
    const user = result.rows[0] as { id: string; account_status: string; password_hash: string };
    const valid = await argon2.verify(user.password_hash, parsed.data.password);
    if (!valid) return reply.code(401).send({ message: "Identificador o contraseña incorrectos." });
    await pool.query("SELECT sync_user_category($1)", [user.id]);
    if (user.account_status !== "ACTIVE") {
      return reply.code(403).send({ message: "La cuenta todavía no está aprobada o no está habilitada." });
    }
    const accessToken = app.jwt.sign({ sub: user.id }, { expiresIn: "15m" });
    return reply.send({ accessToken, tokenType: "Bearer", expiresIn: 900 });
  });

  app.delete("/v1/auth/me", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed = deleteAccountSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "Confirmación de eliminación inválida." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const account = await client.query("SELECT u.account_status, c.password_hash FROM users u JOIN user_credentials c ON c.user_id=u.id WHERE u.id=$1 FOR UPDATE OF u", [request.user.sub]);
      if (!account.rowCount) { await client.query("ROLLBACK"); return reply.code(404).send({ message: "Cuenta no encontrada." }); }
      if (account.rows[0].account_status !== "ACTIVE") { await client.query("ROLLBACK"); return reply.code(403).send({ message: "La cuenta no está habilitada para esta operación." }); }
      const validPassword = await argon2.verify(account.rows[0].password_hash, parsed.data.password);
      if (!validPassword) { await client.query("ROLLBACK"); return reply.code(401).send({ message: "No fue posible confirmar tu identidad." }); }
      const platformAuthority = await client.query("SELECT singleton FROM platform_authority WHERE user_id=$1", [request.user.sub]);
      if (platformAuthority.rowCount) { await client.query("ROLLBACK"); return reply.code(409).send({ message: "La autoridad de la plataforma debe transferirse antes de eliminar esta cuenta." }); }
      const appointments = await client.query("SELECT id FROM administrative_appointments WHERE user_id=$1 AND status IN ($2,$3,$4) LIMIT 1", [request.user.sub, "ACTIVE", "IN_REVIEW", "SUSPENDED"]);
      if (appointments.rowCount) { await client.query("ROLLBACK"); return reply.code(409).send({ message: "Antes de eliminar esta cuenta debe resolverse el cargo administrativo activo." }); }
      const declarations = await client.query("SELECT organization_id FROM registration_club_declarations d JOIN registration_applications a ON a.id=d.application_id WHERE a.user_id=$1 AND d.organization_id IS NOT NULL", [request.user.sub]);
      await client.query("DELETE FROM users WHERE id=$1", [request.user.sub]);
      const organizationIds = declarations.rows.map(row => row.organization_id);
      if (organizationIds.length) {
        await client.query("DELETE FROM organizations o WHERE o.id=ANY($1::uuid[]) AND o.status=$2 AND NOT EXISTS (SELECT 1 FROM registration_club_declarations d WHERE d.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM organization_memberships m WHERE m.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM administrative_appointments a WHERE a.organization_id=o.id)", [organizationIds, "PROVISIONAL"]);
      }
      await client.query("COMMIT");
      return reply.code(204).send();
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(500).send({ message: "No fue posible eliminar la cuenta." });
    } finally { client.release(); }
  });
  app.get("/v1/auth/me", { preHandler: [app.authenticate] }, async request => {
    await pool.query("SELECT sync_user_category($1)", [request.user.sub]);
    const result = await pool.query(
      "SELECT u.id,u.full_name,u.username,u.birth_date,u.phone,u.email,u.sex,u.category,u.account_status,u.email_verified_at," +
      "p.profile_photo_url,p.country,p.city,p.region FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=$1",
      [request.user.sub],
    );
    if (!result.rowCount) return { message: "Cuenta no encontrada." };
    const clubs = await pool.query(
      "SELECT o.id,o.name,o.country,o.city,o.region,m.membership_type FROM organization_memberships m " +
      "JOIN organizations o ON o.id=m.organization_id WHERE m.user_id=$1 AND m.status=$2 ORDER BY lower(o.name)",
      [request.user.sub, "ACTIVE"],
    );
    return { user: result.rows[0], clubs: clubs.rows };
  });
}
