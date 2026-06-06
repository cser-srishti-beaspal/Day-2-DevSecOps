# Securify - Interactive Vulnerability Sandbox

An educational training application containing five vulnerabilities: **OS Command Injection**, **SQL Injection**, **Server-Side Request Forgery (SSRF)**, **Path Traversal (Local File Inclusion)**, and **Reflected Cross-Site Scripting (XSS)**. Designed with a modern dashboard UI to help developers understand, exploit, and remediate web security issues.

---

## 🛠️ Tech Stack
- **Backend**: Node.js & Express.js
- **Frontend**: Glassmorphic Vanilla HTML, CSS, and JS

---

## 🚀 Getting Started

### 1. Install Dependencies
Run npm install to retrieve required dependencies (Express):
```bash
npm install
```

### 2. Start the App
Start the development server:
```bash
npm start
```
The server starts on port `3000`. Open **[http://localhost:3000](http://localhost:3000)** in your browser.

---

## 📂 Code Structure
- [server.js](file:///E:/CAPGEMINI/MAIN/DevSecOps/JustForTest/server.js): Implements the vulnerable API routes and server listening configurations.
- [public/index.html](file:///E:/CAPGEMINI/MAIN/DevSecOps/JustForTest/public/index.html): The layout grid dashboard framework.
- [public/app.js](file:///E:/CAPGEMINI/MAIN/DevSecOps/JustForTest/public/app.js): Handles the client interactive controllers and vulnerability testing.
- [public/style.css](file:///E:/CAPGEMINI/MAIN/DevSecOps/JustForTest/public/style.css): Neon glassmorphic dark-theme configuration file.
- [logs/](file:///E:/CAPGEMINI/MAIN/DevSecOps/JustForTest/logs): Folder containing system logs used by the Path Traversal widget.

---

## 🛡️ Vulnerabilities Checklist

### 1. OS Command Injection (Critical Risk)
- **What it is**: The system executes external processes without cleaning variable inputs.
- **Where**: `/api/ping?ip=...` page.
- **Vulnerability**: Server directly interpolates inputs into `exec("ping -n 1 " + ip)`.
- **How to exploit**: Inject system command sequences using delimiters like `&` (e.g. `127.0.0.1 & dir` or `127.0.0.1 & whoami`).

### 2. SQL Injection (Critical Risk)
- **What it is**: The system executes database queries by dynamically concatenating parameters into SQL strings.
- **Where**: `/api/users?username=...` page.
- **Vulnerability**: Server dynamically queries a simulated user database without sanitization or parameterization.
- **How to exploit**: Run tautology payloads (e.g. `admin' OR '1'='1`) or structural Union queries (e.g. `' UNION SELECT null, null, null, secret FROM users --`).

### 3. Server-Side Request Forgery - SSRF (Critical Risk)
- **What it is**: The server accepts absolute URLs and retrieves network content without whitelist filtering, allowing loopback interaction.
- **Where**: `/api/fetch?url=...` page.
- **Vulnerability**: Dispatches outgoing requests via node client drivers to any input address.
- **How to exploit**: Point the crawler towards internal cloud credentials/metadata files: `http://localhost:3000/api/internal/metadata`.

### 4. Path Traversal (Medium Risk)
- **What it is**: Accessing files outside the intended root folder via unvalidated folder relative paths.
- **Where**: `/api/logs?file=...` page.
- **Vulnerability**: Path resolution uses `path.join(__dirname, 'logs', fileName)` directly without validation.
- **How to exploit**: Request custom files using parent folder lookups: `../package.json` or `../server.js`.

### 5. Reflected XSS (Medium Risk)
- **What it is**: Input parameters reflected directly into dynamic web displays allowing injection of executable script blocks.
- **Where**: `/api/search?q=...` page.
- **Vulnerability**: Endpoint returns unescaped HTML. Client-side loads it using `innerHTML` directly.
- **How to exploit**: Submit payload tags such as `<img src=x onerror=alert('xss-triggered')>` or `<svg onload=alert(document.cookie)>`.
