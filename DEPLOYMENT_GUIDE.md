# LowTechnology Deployment Guide for cyrusle.me

## Overview
This guide will walk you through deploying the LowTechnology electronics store to your domain `cyrusle.me`. The project uses Express.js + SQLite and serves a single-page application from `public/index.html`.

---

## 1. Environment Configuration

Edit `.env` in your project root:

```env
# Port (80 for production with domain, 3000 for local dev)
PORT=80

# Environment mode
NODE_ENV=production

# Session security - generate a new random string
SESSION_SECRET=your_32_char_random_string_here

# Owner email (must match your admin account)
OWNER_EMAIL=admin@cyrusle.me
```

**Important**: Generate a secure `SESSION_SECRET` (32+ random characters). You can use:
```powershell
PS C:\> [System.Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

---

## 2. Domain DNS Configuration

You need to point `cyrusle.me` to your server. There are two approaches:

### Option A: Using a VPS/Cloud Server (Recommended)

If you have a VPS (DigitalOcean, Hetzner, AWS, etc.):

1. **A Record**: Point `cyrusle.me` → Your VPS IP address
2. **A Record**: Point `www.cyrusle.me` → Your VPS IP address

Example for Namecheap/Godaddy:
- Host: `cyrusle.me`, Value: `159.89.XXX.XXX`, Type: `A`
- Host: `www`, Value: `159.89.XXX.XXX`, Type: `A`

### Option B: Using a Hosting Provider

If using shared hosting:
- Add `cyrusle.me` as a domain in your hosting control panel
- Ensure Node.js is supported (or use a VPS instead)

---

## 3. Server Setup on Your Machine

### Install dependencies:
```powershell
PS C:\Lowtechnology> npm install
```

### Run the server locally first to verify:
```powershell
PS C:\Lowtechnology> npm start
```

Visit: `http://localhost:80` or `http://127.0.0.1:80`

---

## 4. Production Deployment

### Option A: Using a VPS (DigitalOcean, Hetzner, Vultr, etc.)

1. **Create a VPS** with at least 1GB RAM
2. **Connect via SSH**
3. **Install Node.js**:
   ```bash
   # On Ubuntu/Debian
   curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
   sudo apt-get install -y nodejs
   ```
4. **Clone your project** to the VPS
5. **Install dependencies**: `npm install`
6. **Set up `.env`** with your production values
7. **Start the server** with PM2 for persistence:
   ```bash
   pm2 start npm -- start
   pm2 save
   pm2 startup
   ```

### Option B: Running Locally with Port 80

If you want to run directly on your machine:

1. **Allow port 80** (may require admin):
   ```powershell
   netsh advfirewall firewall add rule name="LowTechnology Node" dir=in action=allow protocol=tcp localport=80
   ```

2. **Update `.env`**: Set `PORT=80`

3. **Run with admin privileges** or use a port forwarding setup

---

## 5. SSL/TLS Certificate (Critical for HTTPS)

For production, you need HTTPS. Let's Encrypt is free:

### Using Certbot with standalone mode:
```bash
# Install certbot
sudo apt-get install certbot

# Get certificate (stop your server first)
sudo systemctl stop your-node-service
sudo certbot certonly --standalone -d cyrusle.me -d www.cyrusle.me

# Start your server back up
sudo systemctl start your-node-service
```

### Automate renewal:
```bash
sudo crontab -e
# Add: 0 12 * * * /usr/bin/certbot renew --quiet
```

### Update server.js to use HTTPS:
Your `server.js` already has `secure: IS_PROD` in cookie settings. When you have SSL certs, set `NODE_ENV=production` and the cookies will be `secure: true`.

---

## 6. Firebase/Hosting Alternative (Simpler)

If you don't want to manage a VPS, you can use Firebase Hosting + Cloud Functions:

1. **Initialize Firebase**: `firebase init`
2. **Deploy functions**: `firebase deploy --only functions`
3. **Deploy hosting**: `firebase deploy --only hosting`

The existing code has SSR Open Graph support in `server.js` lines 634-654 that works with any Node.js hosting platform.

---

## 7. Testing After Deployment

Visit: `https://cyrusle.me`

**Test these features:**
- ✅ Homepage loads with ring menu
- ✅ Device categories (Loa, Laptop, Điện thoại, Màn hình, Máy ảnh)
- ✅ Add to cart functionality
- ✅ QR payment generation
- ✅ Login/Register
- ✅ Facebook share (should show proper Open Graph images)
- ✅ Mobile responsiveness (test on phone)

---

## 8. Common Issues & Fixes

| Issue | Fix |
|--------|-----|
| **502 Bad Gateway** | Check if Node.js process is running, check port binding |
| **Images not loading** | Ensure `image_url` in DB has proper paths, check CORS |
| **Login not working** | Verify `OWNER_EMAIL` in `.env` matches registered account |
| **QR code blank** | Check `PERSONAL_BANK_CONFIG` in `index.html` matches your bank |
| **SEO meta not updating** | Ensure `/san-pham/:slug` and `/loai/:catSlug` routes work |
| **Database locked** | Add `PRAGMA journal_mode = WAL;` (already in server.js) |

---

## 9. Maintenance

### Backup database:
```bash
# On your VPS or local machine
sqlite3 data/lowtechnology.db ".backup backup_$(date +%Y%m%d).db"
```

### Restart server:
```bash
pm2 restart lowtechnology
```

### View logs:
```bash
pm2 logs lowtechnology
```

---

## Quick Checklist Before Going Live

- [ ] `.env` configured with correct `OWNER_EMAIL` and secure `SESSION_SECRET`
- [ ] DNS A records pointing to your server IP
- [ ] HTTPS/SSL certificate installed (Let's Encrypt)
- [ ] `npm install` completed
- [ ] Database seeded with devices (runs automatically on first start)
- [ ] Tested all main flows: browse, add to cart, checkout, login
- [ ] Mobile responsiveness verified
- [ ] Facebook share link preview works (use https://developers.facebook.com/tools/debug/)

---