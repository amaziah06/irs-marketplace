# IRS Marketplace – Shop. Sell. Connect.
Node.js (Express) + SQLite web app for the International Relations Department, ESUT. Deploys as a Render **Web Service**.

## Deploy on Render (beginner steps)
1. Create a free GitHub account, make a new repository, and upload everything in this folder (not `node_modules`, `data` or `.env`).
2. On render.com: **New → Web Service** → connect the repository.
3. Settings: Runtime **Node**, Build Command `npm install`, Start Command `npm start`.
4. **Environment** tab, add: `SESSION_SECRET` (long random text), `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `NODE_ENV=production`, `DATA_DIR=/var/data`, and `BASE_URL` (your Render URL, e.g. https://irs-marketplace.onrender.com).
5. **IMPORTANT – keep your data:** Render's disk is wiped on every deploy unless you attach a **Disk** (paid plan). In the service, **Disks → Add Disk**, mount path `/var/data`. Without it, all users, vendors, orders and uploaded photos are lost on redeploy/restart. (`render.yaml` already describes this setup.)
6. Deploy. Open your URL, log in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` (created automatically on first start). Then remove `ADMIN_PASSWORD` from the environment if you like.
7. Custom domain: Render service → **Settings → Custom Domains**, and follow the DNS instructions.

## Run locally
```
npm install
ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=ChangeMe123 npm start     # http://localhost:3000
```

## Test each role
- **Buyer:** Register → log in → search → add to cart → checkout.
- **Vendor:** `/vendor/apply` → log in as admin → Admin ▸ Vendors ▸ Approve → copy the activation link shown (it is emailed too when SMTP is set) → open it, choose a password → log in as vendor → add listings.
- **Payments:** the order stays "awaiting payment" until the admin confirms it in Admin ▸ Orders (audit-logged). Vendors can only fulfil confirmed items.

## Email (optional)
Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` (e.g. from Brevo, Resend SMTP, Gmail app password). Without SMTP, buyer accounts are auto-verified and activation links appear on the admin screen.

## Buyer–vendor messaging
Buyers tap “I want to buy this: message vendor” on a listing (or “Message this business”). The vendor gets a notification (🔔) and a chat opens. Adding to cart and placing an order also notify the vendor. Chat refreshes every 3 seconds and shows a green dot when the other person is online. Messages are saved, so the other person can reply later if offline.

## Also included
- **Password reset:** "Forgot password?" on the login page emails a 1-hour, single-use link. Without SMTP the link is only printed in the server log (Render → Logs), so set SMTP before launch. Admin ▸ Vendors can also issue a reset link for an activated vendor.
- **Reviews & ratings:** a buyer can review a product once, after the vendor marks their order completed. Vendor ratings show on cards and profiles, and search can filter or sort by rating. Admins can remove abusive reviews (audit-logged).
- **Photos:** up to 5 per listing, with a gallery on the product page; vendors can delete photos when editing.
- **Analytics:** Admin ▸ Analytics (orders, confirmed sales, new buyers, top vendors, listings by category) and a sales chart on each vendor dashboard.

## Not yet included
Paystack/Flutterwave server-side verification, autocomplete beyond category names, image messages in chat.
