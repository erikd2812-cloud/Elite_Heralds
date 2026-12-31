# ELITE HERALDS

Plataforma digital de gestión para Conquistadores y Guías Mayores.

## Estructura

- `apps/web`: interfaz web React + TypeScript + Vite.
- `apps/api`: API Fastify + TypeScript.
- `apps/api/migrations`: migraciones PostgreSQL.

## Requisitos

- Node.js 22 o superior.
- npm 10 o superior.
- PostgreSQL para ejecutar la API con persistencia.

## Desarrollo

```bash
npm install
npm run dev
```

La interfaz web utiliza el proxy de Vite para enviar las rutas `/v1` a la API local en `http://127.0.0.1:3000`. En otra terminal:

```bash
npm run dev:api
```

Configura las variables de entorno de la API tomando como referencia `apps/api/.env.example`. Aplica manualmente las migraciones SQL antes de utilizar endpoints que requieren base de datos.

## Verificaciones

```bash
npm run typecheck
npm run build
```

## Estado

Este repositorio contiene el andamiaje inicial de identidad, registro e inicio de sesión. La aprobación administrativa, los módulos institucionales y la infraestructura de producción todavía no están implementados. No contiene secretos ni credenciales reales.
