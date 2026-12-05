# PATHWAY

Your pocket mentor for the moments school and coaching don't cover. An AI-powered web app prototype for Indian high-school students, built for NIC 2.0.

## Current project

- `index.html`: standalone frontend prototype. Rescue Mode and Find Your Path run in the browser; the Kota Local Guide currently shows category placeholders, not verified venue listings.
- `server.js`: Node.js HTTP server and authentication/account API.
- `package.json`: start script and Node.js engine requirement.

## Run locally

Requires **Node.js 22.13 or newer** (uses the built-in `node:sqlite`; no npm packages are required).

```sh
npm start
```

Then open http://localhost:3000.

## Backend status and limitations

The backend provides account, session, profile, and health endpoints. **The current `index.html` does not yet contain the login form or load an auth client**, so the account API is not connected to the visible frontend. The earlier `auth-client.js` draft expects DOM elements and functions that are not present in the current `index.html`; it is intentionally not included as an active script.

The Rescue Mode and Find Your Path flows are local prototype logic, not server-backed AI services. The Local Guide contains categories only; it does not provide verified business listings.

## Deploy on Render

Use the [Deploy to Render](https://render.com/deploy?repo=https://github.com/architru/Project-1) setup flow. Select the free plan to start. The Blueprint uses Node.js, runs `npm start`, and checks `/api/health`.

**Prototype limitation:** this free setup does not provide persistent SQLite storage. Do not rely on account data surviving restarts or redeploys. Before enabling real account signup, move account storage to a managed persistent database or a paid persistent disk, and connect the frontend to the backend with a reviewed authentication integration.

## Deployment requirements

Run this as a Node.js web service (not GitHub Pages). Use HTTPS, set `NODE_ENV=production`, set `TRUST_PROXY=1` only when behind a trusted reverse proxy, and attach persistent storage for the `data/` directory. Without persistent storage, account records may be lost on restart or redeploy.

## Safety and privacy

PATHWAY is not therapy or an emergency service. The prototype directs users who need more support toward a trusted adult or qualified professional. Do not enter real personal or sensitive information into this prototype.
