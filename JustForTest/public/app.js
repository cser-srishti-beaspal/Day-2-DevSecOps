// Tab Navigation
function switchTab(tabId) {
  // Hide all tab contents
  const tabs = document.querySelectorAll('.tab-content');
  tabs.forEach(tab => tab.classList.remove('active'));

  // Deactivate all nav buttons
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => item.classList.remove('active'));

  // Show selected tab content
  const activeTab = document.getElementById(tabId);
  if (activeTab) {
    activeTab.classList.add('active');
  }

  // Find corresponding nav button and activate it
  navItems.forEach(item => {
    if (item.getAttribute('onclick').includes(tabId)) {
      item.classList.add('active');
    }
  });
}

// Exploit Payload Helper
function setPayload(inputId, payload) {
  const inputEl = document.getElementById(inputId);
  if (inputEl) {
    inputEl.value = payload;
  }
}

// 1. OS Command Injection Testbed Logic
async function runPing() {
  const ipInput = document.getElementById('ping-ip');
  const terminal = document.getElementById('ping-terminal');
  
  if (!ipInput || !terminal) return;
  
  const ip = ipInput.value;
  terminal.textContent = `admin@securify:~$ ping -n 1 ${ip}\nRunning ping operation, please wait...\n`;
  terminal.classList.add('running');

  try {
    const response = await fetch(`/api/ping?ip=${encodeURIComponent(ip)}`);
    const data = await response.json();
    
    terminal.classList.remove('running');
    terminal.textContent = `admin@securify:~$ ${data.command || 'ping -n 1 ' + ip}\n\n${data.output}`;
  } catch (err) {
    terminal.classList.remove('running');
    terminal.textContent = `admin@securify:~$ ping -n 1 ${ip}\n\n[ERROR] Connection failed: ${err.message}`;
  }
}

// 2. SQL Injection (SQLi) Testbed Logic
async function runSqlSearch() {
  const usernameInput = document.getElementById('sqli-username');
  const queryDisplay = document.getElementById('sqli-query');
  const resultsTable = document.getElementById('sqli-results').getElementsByTagName('tbody')[0];
  
  if (!usernameInput || !queryDisplay || !resultsTable) return;

  const username = usernameInput.value;
  resultsTable.innerHTML = `<tr><td colspan="4" class="loading">Running query on database context...</td></tr>`;

  try {
    const response = await fetch(`/api/users?username=${encodeURIComponent(username)}`);
    const data = await response.json();

    // Show executed query string
    queryDisplay.textContent = data.query;

    // Render results
    resultsTable.innerHTML = '';
    if (data.results && data.results.length > 0) {
      data.results.forEach(row => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${row.id !== null ? row.id : 'N/A'}</td>
          <td>${escapeHtml(row.username)}</td>
          <td>${escapeHtml(row.role)}</td>
          <td class="secret-data">${row.secret ? escapeHtml(row.secret) : '<em>Encrypted / Hidden</em>'}</td>
        `;
        resultsTable.appendChild(tr);
      });
    } else {
      resultsTable.innerHTML = `<tr><td colspan="4" class="no-data">0 records matched query.</td></tr>`;
    }
  } catch (err) {
    resultsTable.innerHTML = `<tr><td colspan="4" class="error">Error querying registry: ${err.message}</td></tr>`;
  }
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// 3. Server-Side Request Forgery (SSRF) Logic
async function runFetchProxy() {
  const urlInput = document.getElementById('ssrf-url');
  const terminal = document.getElementById('ssrf-terminal');
  
  if (!urlInput || !terminal) return;

  const targetUrl = urlInput.value;
  terminal.textContent = `proxy-fetcher:~$ curl -i -X GET "${targetUrl}"\nEstablishing outbound gateway session...\n`;
  terminal.classList.add('running');

  try {
    const response = await fetch(`/api/fetch?url=${encodeURIComponent(targetUrl)}`);
    const data = await response.json();
    
    terminal.classList.remove('running');
    if (response.ok) {
      let outputText = `HTTP/1.1 ${data.statusCode}\n`;
      for (const [key, value] of Object.entries(data.headers || {})) {
        outputText += `${key}: ${value}\n`;
      }
      outputText += `\n${data.body}`;
      terminal.textContent = outputText;
    } else {
      terminal.textContent = `proxy-fetcher:~$ Error response: ${data.error}`;
    }
  } catch (err) {
    terminal.classList.remove('running');
    terminal.textContent = `proxy-fetcher:~$ HTTP fetch transaction failed: ${err.message}`;
  }
}

// 4. Path Traversal Testbed Logic
function onLogSelectChange() {
  const select = document.getElementById('log-select');
  const customPathGroup = document.getElementById('custom-path-group');
  
  if (select.value === 'custom') {
    customPathGroup.classList.remove('hide');
  } else {
    customPathGroup.classList.add('hide');
  }
}

async function readLog() {
  const select = document.getElementById('log-select');
  const customPath = document.getElementById('log-custom-path');
  const display = document.getElementById('log-content-display');
  const pathInfo = document.getElementById('resolved-path');

  let fileName = '';
  if (select.value === 'custom') {
    fileName = customPath.value;
  } else {
    fileName = select.value;
  }

  if (!fileName) {
    alert('Please enter a file path or select a log.');
    return;
  }

  display.textContent = 'Fetching file content...';
  pathInfo.textContent = 'Resolving...';

  try {
    const response = await fetch(`/api/logs?file=${encodeURIComponent(fileName)}`);
    const data = await response.json();

    if (response.ok) {
      display.textContent = data.content;
      pathInfo.textContent = `Resolved Path: ${data.path}`;
    } else {
      display.textContent = `[Server Error] ${data.error}`;
      pathInfo.textContent = `Failed Resolution`;
    }
  } catch (err) {
    display.textContent = `[Network Error] Failed to contact API: ${err.message}`;
    pathInfo.textContent = `Error`;
  }
}

function useTraversalPayload(payload) {
  const select = document.getElementById('log-select');
  const customPath = document.getElementById('log-custom-path');
  
  select.value = 'custom';
  onLogSelectChange();
  customPath.value = payload;
}

// 5. Reflected XSS Testbed Logic
async function executeSearch() {
  const searchInput = document.getElementById('search-input');
  const output = document.getElementById('search-output');
  
  if (!searchInput || !output) return;

  const query = searchInput.value;
  output.innerHTML = `<div class="searching">Searching database for "${query}"...</div>`;

  try {
    const response = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
    const htmlSnippet = await response.text();
    
    output.innerHTML = htmlSnippet;

    const scripts = output.querySelectorAll('script');
    scripts.forEach(script => {
      const newScript = document.createElement('script');
      newScript.text = script.textContent;
      document.body.appendChild(newScript).parentNode.removeChild(newScript);
    });

  } catch (err) {
    output.innerHTML = `<div class="error-banner">Failed to execute search: ${err.message}</div>`;
  }
}
