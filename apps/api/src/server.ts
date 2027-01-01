import Fastify from "fastify";
import jwt from "@fastify/jwt";
import { config } from "./config.js";
import { checkDatabase } from "./db.js";
import { registerAuthRoutes } from "./auth.js";
import { registerRegistrationRoutes } from "./registration-routes.js";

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

try {
  await app.listen({ host: config.HOST, port: config.PORT });
} catch (error) {
  app.log.error(error);
  process.exit(1);
}
