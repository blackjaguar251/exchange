# Exchange

Mobile-first USD/USDT to Birr exchange application.

## Local development

Run the backend; it serves the frontend and API together on the same port:

```powershell
cd backend
npm install
npm run dev
```

Open `http://localhost:3001` (or the port set in `backend/.env`).

The backend reads `DATABASE_URL`, `P2P_ARMY_API_KEY`, `BIRRTRUST_API_KEY`, `BIRRTRUST_API_URL`, `FRONTEND_ORIGIN`, and an optional `ANALYTICS_SALT` from its environment. `BIRRTRUST_API_KEY` and `BIRRTRUST_API_URL` are used server-side for completed receipt verification. Set a long random `ANALYTICS_SALT` in production so visitor fingerprints cannot be reused across deployments. Never commit `backend/.env`.

Uploaded assets use the canonical `backend/uploadFile` directory: public banners are stored in `backend/uploadFile/banners`, while user receipts and support attachments are stored in `backend/uploadFile/user_receipt` and are served only through authenticated API routes.

## Render and Neon

`render.yaml` deploys only the Express backend. In Render, set `DATABASE_URL` to the Neon connection string with `sslmode=require`, set `P2P_ARMY_API_KEY`, and set `FRONTEND_ORIGIN` to the deployed frontend origin. The backend listens on Render's `PORT` and `0.0.0.0`.

## GitHub Pages frontend

The GitHub Actions workflow deploys `frontend` to GitHub Pages. In the repository settings, add an Actions secret named `EXCHANGE_API_URL` containing the deployed Render backend URL, for example `https://exchange-backend.onrender.com`. Then set **Settings → Pages → Source** to **GitHub Actions**. The frontend URL will be:

`https://blackjaguar251.github.io/exchange/`
