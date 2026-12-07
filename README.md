# Validador de planeación pedagógica (Render, con contraseña)

Página para que cada líder de ficha revise las fechas de clase de su formato de planeación pedagógica. Un servidor mínimo (Express) pide una contraseña antes de mostrar la página y el archivo de ambientes por defecto.

**Este repositorio debe ser PRIVADO**, porque `config/ambientes.xls` tiene información interna del centro.

## Estructura

- `server.js`: login con contraseña, sesión en cookie firmada y rutas protegidas.
- `public/index.html`: la página del validador.
- `config/ambientes.xls`: archivo de ambientes por defecto (solo se entrega con sesión iniciada).
- `render.yaml`: configuración para Render.

## Desplegar en Render (gratis)

1. Subir esta carpeta a un repositorio **privado** de GitHub.
2. En Render: **New → Blueprint**, conectar el repositorio. Render lee `render.yaml` y crea el servicio (plan Free).
3. Cuando lo pida, escribir `APP_PASSWORD`: la contraseña que se compartirá con los líderes (mínimo 10 caracteres). `SESSION_SECRET` lo genera Render solo.
4. Esperar el despliegue y abrir la URL `https://validador-planeacion-xxxx.onrender.com`.

Alternativa sin Blueprint: **New → Web Service**, repositorio privado, Build `npm ci --omit=dev`, Start `npm start`, Health check `/health`, y en *Environment* las variables de `.env.example`.

## Uso diario

- **Cambiar el archivo de ambientes para todos:** reemplazar `config/ambientes.xls` en el repositorio (mismo nombre). Render vuelve a desplegar solo en unos minutos.
- **Cambiar la contraseña:** editar `APP_PASSWORD` en Render → Environment. Todas las sesiones abiertas se cierran.
- La sesión dura 8 horas (`SESSION_HOURS`).

## Seguridad

- Contraseña comparada en tiempo constante; máximo 5 intentos fallidos cada 15 minutos por IP.
- Cookie de sesión `httpOnly`, `secure` (en producción), `sameSite=lax`, firmada con HMAC.
- Los POST verifican que el origen sea el mismo sitio.
- Cabeceras de seguridad con helmet (CSP, nosniff, frame-ancestors, HSTS).
- El servidor no arranca si faltan `APP_PASSWORD` o `SESSION_SECRET`.
- Las planeaciones no se suben al servidor: se leen en el navegador de cada líder.

## Limitaciones del plan gratuito de Render

- El servicio se duerme tras 15 minutos sin visitas; la primera visita después tarda alrededor de un minuto.
- El disco no es permanente: el archivo por defecto se cambia en el repositorio, no desde la página. Desde *Configuración* cada líder puede subir otro archivo, pero queda solo en su navegador.

## Prueba local

```bash
npm install
cp .env.example .env   # y editar valores; luego:
APP_PASSWORD=... SESSION_SECRET=... NODE_ENV=development node server.js
```
