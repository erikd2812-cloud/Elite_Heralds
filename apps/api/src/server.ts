import Fastify from "fastify";
import jwt from "@fastify/jwt";
import { config } from "./config.js";
import { checkDatabase, pool } from "./db.js";
import { registerAuthRoutes } from "./auth.js";
import { registerRegistrationRoutes } from "./registration-routes.js";
import { registerAuthActionRoutes } from "./auth-action-routes.js";
import { registerPlatformAdminRoutes } from "./platform-admin-routes.js";
import { registerAdministrativeRoutes } from "./administrative-routes.js";
import { registerProfileChangeRoutes } from "./profile-change-routes.js";

declare module "fastify" {
  interface FastifyInstance {
    authenticate: (request: import("fastify").FastifyRequest, reply: import("fastify").FastifyReply) => Promise<void>;
  }
}

const app = Fastify({ logger: true, bodyLimit: 1_048_576 });

await app.register(jwt, { secret: config.JWT_SECRET });
app.decorate("authenticate", async (request, reply) => {
  try {
    await request.jwtVerify();
    const account = await pool.query("SELECT account_status FROM users WHERE id=$1", [request.user.sub]);
    if (!account.rowCount || account.rows[0].account_status !== "ACTIVE") {
      await reply.code(401).send({ message: "La sesión ya no está autorizada." });
    }
  } catch {
    await reply.code(401).send({ message: "Autenticación requerida." });
  }
});

app.get("/health", async () => ({ status: "ok" }));
app.get("/ready", async (_request, reply) => {
  try {
    await checkDatabase();
    return { status: "ready", database: "connected" };
  } catch {
    return reply.code(503).send({ status: "not_ready", database: "unavailable" });
  }
});

await registerAuthRoutes(app);
await registerRegistrationRoutes(app);
await registerAuthActionRoutes(app);
await registerPlatformAdminRoutes(app);
await registerAdministrativeRoutes(app);
await registerProfileChangeRoutes(app);

try {
  await app.listen({ host: config.HOST, port: config.PORT });
} catch (error) {
  app.log.error(error);
  process.exit(1);
}
