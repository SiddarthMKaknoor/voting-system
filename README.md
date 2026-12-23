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
- Node.js 20+
- MongoDB local instance or MongoDB Atlas connection string

## Run locally
1. Install dependencies:
   ```bash
   npm install
   npm --prefix server install
   npm --prefix client install
   ```
2. Copy `server/.env.example` to `server/.env` and set `MONGO_URI` and a long `JWT_SECRET`.
3. Start MongoDB.
4. Run:
   ```bash
   npm run dev
   ```
5. Open the Vite URL shown in the terminal (usually `http://localhost:5173`).

## First system administrator
Register an account through the app, then promote it manually in MongoDB:
```js
db.users.updateOne({ email: "you@example.com" }, { $set: { role: "system_admin" } })
```
This is intentional: public registration must never let a user choose an administrator role.

## Demo workflow
1. Register a voter.
2. Create a separate account and promote it to `election_admin` or `system_admin` in MongoDB.
3. As an election admin, create an election and add candidates.
4. Open the election as a voter and cast a ballot.
5. Configure election dates/status and publish results when appropriate.

## Important security note
This is an educational prototype, not a certified election system. The API uses server-side role checks, hashed passwords, and a unique compound database index to reject duplicate ballots. A production election system needs independent security review, threat modelling, privacy review, verifiable election procedures, robust audit controls, operational monitoring, backups, secure ballot separation, and legal compliance. Do not use this project for legally binding public elections.
