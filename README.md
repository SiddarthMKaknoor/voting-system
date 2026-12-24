# VOTEX – Online Voting System

A full-stack demonstration project for organizational and college elections.

## Stack
- React + Vite
- Tailwind CSS
- Node.js + Express
- MongoDB + Mongoose
- JWT authentication + bcrypt password hashing
- Recharts + Lucide React

## Requirements
- Node.js 22 LTS
- MongoDB local instance or MongoDB Atlas connection string

## Run locally
1. Install dependencies:
   ```bash
   npm ci
   npm ci --prefix server
   npm ci --prefix client
   ```
2. Copy `server/.env.example` to `server/.env` and set `MONGO_URI` and a long `JWT_SECRET`.
3. Start MongoDB.
4. Run:
   ```bash
   npm run dev
   ```
5. Open the Vite URL shown in the terminal (usually `http://localhost:5173`).

## Deploy to Render
The included `render.yaml` configures a single Node web service. Render builds the React client, starts the Express server from the root `npm start` script, and checks `/api/health`. Express serves the built client and API from the same service, so the client uses the same-origin `/api` URL.

Configure these values in Render:
- `MONGO_URI`: a persistent MongoDB Atlas connection string. URL-encode special characters in the username/password and allow the Render service's outbound IP addresses in Atlas Network Access.
- `JWT_SECRET`: Render generates this from `render.yaml`; keep it private and at least 32 characters.
- `NODE_ENV`: set to `production` (configured in `render.yaml`).

Do not use Render's local filesystem or a local MongoDB URL for persistent voting data. If hosting the frontend separately, set `VITE_API_URL` at client build time to the backend origin plus `/api`, and set the backend `CLIENT_ORIGIN` to the exact frontend origin.

## First system administrator
Create an organization before registering, because public registration requires an active organization membership slug. In MongoDB, insert the initial organization:
```js
db.organizations.updateOne(
  { slug: "north-campus" },
  { $setOnInsert: { name: "North Campus", slug: "north-campus", active: true } },
  { upsert: true }
)
```
Register using `north-campus`, then promote that account manually:
```js
db.users.updateOne({ email: "you@example.com" }, { $set: { role: "system_admin" } })
```
This is intentional: public registration must never let a user choose an administrator role.

## Demo workflow
1. Register a voter.
2. Create a separate account and promote it to `election_admin` or `system_admin` in MongoDB.
3. As an election admin, create an election using its active organization name or membership slug, then add candidates whose positions match the election.
4. Open the election as a voter and cast a ballot.
5. Configure election dates/status and publish results when appropriate.

## Important security note
This is an educational prototype, not a certified election system. The API uses server-side role checks, hashed passwords, and a unique compound database index to reject duplicate ballots. A production election system needs independent security review, threat modelling, privacy review, verifiable election procedures, robust audit controls, operational monitoring, backups, secure ballot separation, and legal compliance. Do not use this project for legally binding public elections.
