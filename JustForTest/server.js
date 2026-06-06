const express = require('express');
const path = require('path');
const fs = require('fs');
const { execFile } = require('child_process');
const http = require('http');
const https = require('https');
const urlModule = require('url');
const dns = require('dns');

const app = express();
const PORT = process.env.PORT || 3000;

// Serve static files from the 'public' directory
app.use(express.static(path.join(__dirname, 'public')));

// Mock users database for SQL Injection simulation
const mockUsersTable = [
  { id: 1, username: 'admin', role: 'administrator', secret: 'FLAG{sqli_database_takeover_successful}' },
  { id: 2, username: 'alice', role: 'developer', secret: 'dev_access_key_9931' },
  { id: 3, username: 'bob', role: 'guest', secret: 'bob_password_xyz' }
];

/**
 * Utility functions for security validation and sanitization
 */
function escapeHtml(unsafe) {
  if (typeof unsafe !== 'string') return unsafe;
  return unsafe
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function isPrivateIp(ip) {
  if (!ip) return true;

  // Simple parsing of IPv4
  const ipv4Match = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4Match) {
    const o1 = parseInt(ipv4Match[1], 10);
    const o2 = parseInt(ipv4Match[2], 10);
    const o3 = parseInt(ipv4Match[3], 10);
    const o4 = parseInt(ipv4Match[4], 10);

    if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255) return true;

    if (o1 === 127) return true; // loopback
    if (o1 === 10) return true;  // class A private
    if (o1 === 172 && (o2 >= 16 && o2 <= 31)) return true; // class B private
    if (o1 === 192 && o2 === 168) return true; // class C private
    if (o1 === 169 && o2 === 254) return true; // link-local
    if (o1 === 0) return true; // local network

    return false;
  }

  // Simple parsing of IPv6
  const normalizedIpv6 = ip.toLowerCase();
  if (normalizedIpv6 === '::1' || normalizedIpv6 === '0:0:0:0:0:0:0:1') return true;
  if (normalizedIpv6.startsWith('fe80:')) return true;
  if (normalizedIpv6.startsWith('fc00:') || normalizedIpv6.startsWith('fd00:')) return true;

  return false;
}

/**
 * 1. Vulnerability: Reflected Cross-Site Scripting (XSS) - Fixed
 */
app.get('/api/search', (req, res) => {
  const query = req.query.q || '';
  res.send(`
    <div class="search-result-banner">
      <h3>Search results for: <span class="highlight-query">${escapeHtml(query)}</span></h3>
      <p class="result-message">0 results found. Try adjusting your query parameters.</p>
    </div>
  `);
});

/**
 * 2. Vulnerability: Path Traversal (LFI - Local File Inclusion) - Fixed
 */
app.get('/api/logs', (req, res) => {
  const fileName = req.query.file;
  if (!fileName) {
    return res.status(400).json({ error: 'File parameter is required' });
  }

  const baseDir = path.resolve(__dirname, 'logs');
  const filePath = path.resolve(baseDir, fileName);

  const relative = path.relative(baseDir, filePath);
  const isSafe = !relative.startsWith('..') && !path.isAbsolute(relative);

  if (!isSafe) {
    return res.status(403).json({ error: 'Access denied: Path traversal detected' });
  }

  try {
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: `File not found: ${fileName}` });
    }
    const content = fs.readFileSync(filePath, 'utf8');
    res.json({ content, path: filePath });
  } catch (err) {
    res.status(500).json({ error: `Internal error reading file: ${err.message}` });
  }
});

/**
 * 3. Vulnerability: OS Command Injection - Fixed
 */
app.get('/api/ping', (req, res) => {
  const ip = req.query.ip;
  if (!ip) {
    return res.status(400).json({ error: 'IP/Host parameter is required' });
  }

  // Strict check to prevent shell command injection
  const hostRegex = /^[a-zA-Z0-9.-]+$/;
  if (!hostRegex.test(ip)) {
    return res.status(400).json({ error: 'Invalid IP/Host parameter' });
  }

  const command = `ping -n 1 ${ip}`;
  
  // Use execFile instead of exec for defense-in-depth to avoid shell parsing
  execFile('ping', ['-n', '1', ip], (error, stdout, stderr) => {
    res.json({
      command: command,
      output: stdout || stderr || error?.message || 'Command executed with no output.'
    });
  });
});

/**
 * 4. Vulnerability: SQL Injection (SQLi) - Fixed
 * Simulates query execution using a parameterized query format.
 */
app.get('/api/users', (req, res) => {
  const username = req.query.username || '';
  const query = `SELECT id, username, role FROM users WHERE username = ? [Param: "${username}"]`;

  // Exact lookup: safely maps the parameterized username lookup
  const user = mockUsersTable.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (user) {
    return res.json({
      query: query,
      results: [{ id: user.id, username: user.username, role: user.role }]
    });
  }

  res.json({
    query: query,
    results: []
  });
});

/**
 * 5. Vulnerability: Server-Side Request Forgery (SSRF) - Fixed
 * Fetches remote resource safely by verifying the target URL does not resolve to private network space.
 */
app.get('/api/fetch', (req, res) => {
  const targetUrl = req.query.url;
  if (!targetUrl) {
    return res.status(400).json({ error: 'URL parameter is required' });
  }

  try {
    const parsedUrl = urlModule.parse(targetUrl);
    
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return res.status(400).json({ error: 'Only http and https protocols are allowed' });
    }

    const hostname = parsedUrl.hostname;
    if (!hostname) {
      return res.status(400).json({ error: 'Invalid URL hostname' });
    }

    // Lookup IP address to verify it is not in a private IP block (SSRF prevention)
    dns.lookup(hostname, (err, address) => {
      if (err) {
        return res.status(400).json({ error: `DNS lookup failed for hostname: ${hostname}` });
      }

      if (isPrivateIp(address)) {
        return res.status(403).json({ error: 'Access to private or local addresses is forbidden' });
      }

      const client = parsedUrl.protocol === 'https:' ? https : http;

      client.get(targetUrl, (response) => {
        let data = '';
        response.on('data', (chunk) => { data += chunk; });
        response.on('end', () => {
          res.json({
            url: targetUrl,
            statusCode: response.statusCode,
            headers: response.headers,
            body: data.length > 2000 ? data.substring(0, 2000) + '\n... [TRUNCATED]' : data
          });
        });
      }).on('error', (err) => {
        res.status(500).json({ error: `Request failed: ${err.message}` });
      });
    });
  } catch (err) {
    res.status(400).json({ error: `Invalid URL: ${err.message}` });
  }
});

/**
 * Internal system endpoint mimicking a cloud metadata service (e.g., AWS IMDS).
 * Reachable locally, typically target of SSRF attacks.
 */
app.get('/api/internal/metadata', (req, res) => {
  res.json({
    status: 'success',
    environment: 'production',
    provider: 'SecurifyInternalEngine',
    aws_credential_mock: {
      AccessKeyId: 'ASIAIOSFODNN7EXAMPLE',
      SecretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      Token: 'FLAG{ssrf_cloud_credentials_compromised}'
    },
    authorized_keys: ['ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3... admin@internal']
  });
});

app.listen(PORT, () => {
  console.log(`====================================================`);
  console.log(` Vulnerable assessment server started on port ${PORT}`);
  console.log(` Open http://localhost:${PORT} in your browser to view.`);
  console.log(` WARNING: THIS APP IS INTENTIONALLY VULNERABLE.`);
  console.log(`====================================================`);
});
