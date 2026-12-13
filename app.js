/* ============================================================
 * SeedAim Scanner — app.js (v7 — smart RPC rotation + colors)
 * ============================================================ */

(function () {
  'use strict';

  // ============================================================
  // 1. BIP39
  // ============================================================
  const BIP39_WORDS = window.BIP39_WORDLIST || [];
  const WORD_INDEX = new Map();
  BIP39_WORDS.forEach((w, i) => WORD_INDEX.set(w, i));

  function sha256(bytes) {
    function rightRotate(v, a) { return (v >>> a) | (v << (32 - a)); }
    const mathPow = Math.pow, maxWord = mathPow(2, 32);
    const words = [];
    const asciiBitLength = bytes.length * 8;
    let hash = sha256.h = sha256.h || [];
    let k = sha256.k = sha256.k || [];
    let primeCounter = k.length;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    hash = hash.slice(0);
    for (let i = 0; i < bytes.length; i++) {
      const b = typeof bytes === 'string' ? bytes.charCodeAt(i) : bytes[i];
      words[i >> 2] |= b << ((3 - (i % 4)) * 8);
    }
    words[asciiBitLength >> 5] |= 0x80 << (24 - (asciiBitLength % 32));
    words[(((asciiBitLength + 64) >> 9) << 4) + 15] = asciiBitLength;
    for (let i = 0; i < words.length; i += 16) {
      const w = words.slice(i, i + 16);
      for (let n = 0; n < 16; n++) { if (w[n] === undefined) w[n] = 0; }
      let a = hash[0], b = hash[1], c = hash[2], d = hash[3];
      let e = hash[4], f = hash[5], g = hash[6], h = hash[7];
      for (let j = 0; j < 64; j++) {
        if (j >= 16) {
          const s0 = rightRotate(w[j - 15], 7) ^ rightRotate(w[j - 15], 18) ^ (w[j - 15] >>> 3);
          const s1 = rightRotate(w[j - 2], 17) ^ rightRotate(w[j - 2], 19) ^ (w[j - 2] >>> 10);
          w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
        }
        const ch = (e & f) ^ ((~e) & g);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const s0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
        const s1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
        const t1 = (h + s1 + ch + k[j] + w[j]) | 0;
        const t2 = (s0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      hash[0] = (hash[0] + a) | 0;
      hash[1] = (hash[1] + b) | 0;
      hash[2] = (hash[2] + c) | 0;
      hash[3] = (hash[3] + d) | 0;
      hash[4] = (hash[4] + e) | 0;
      hash[5] = (hash[5] + f) | 0;
      hash[6] = (hash[6] + g) | 0;
      hash[7] = (hash[7] + h) | 0;
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (hash[i] >>> 24) & 0xff;
      out[i * 4 + 1] = (hash[i] >>> 16) & 0xff;
      out[i * 4 + 2] = (hash[i] >>> 8) & 0xff;
      out[i * 4 + 3] = hash[i] & 0xff;
    }
    return out;
  }

  function generateMnemonic() {
    if (BIP39_WORDS.length !== 2048) return '';
    const entropy = new Uint8Array(16);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(entropy);
    } else {
      for (let i = 0; i < 16; i++) entropy[i] = Math.floor(Math.random() * 256);
    }
    const hash = sha256(entropy);
    const checksumBits = hash[0] >> 4;
    const bits = [];
    for (let i = 0; i < 16; i++) {
      for (let b = 7; b >= 0; b--) bits.push((entropy[i] >> b) & 1);
    }
    for (let b = 3; b >= 0; b--) bits.push((checksumBits >> b) & 1);
    const words = [];
    for (let i = 0; i < 12; i++) {
      let idx = 0;
      for (let b = 0; b < 11; b++) idx = (idx << 1) | bits[i * 11 + b];
      words.push(BIP39_WORDS[idx]);
    }
    return words.join(' ');
  }

  function validateMnemonic(mnemonic) {
    const words = mnemonic.split(' ');
    if (words.length !== 12) return false;
    const bits = [];
    for (const w of words) {
      const idx = WORD_INDEX.get(w);
      if (idx === undefined) return false;
      for (let b = 10; b >= 0; b--) bits.push((idx >> b) & 1);
    }
    const entropy = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      let byte = 0;
      for (let b = 0; b < 8; b++) byte = (byte << 1) | bits[i * 8 + b];
      entropy[i] = byte;
    }
    const hash = sha256(entropy);
    const expected = hash[0] >> 4;
    let actual = 0;
    for (let b = 0; b < 4; b++) actual = (actual << 1) | bits[128 + b];
    return actual === expected;
  }

  // ============================================================
  // 2. NETWORKS with multiple RPC endpoints (rotating)
  // ============================================================
  const NETWORKS = [
    { id:'btc', name:'Bitcoin', symbol:'BTC', kind:'btc',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/btc.svg',
      endpoints:[
        { url:'https://blockstream.info/api', type:'utxo' },
        { url:'https://mempool.space/api', type:'utxo' },
        { url:'https://blockchain.info', type:'blockchain_info' },
        { url:'https://api.blockcypher.com/v1/btc/main', type:'blockcypher_btc' },
        { url:'https://chain.api.btc.com/v3/address', type:'btccom' },
      ],
    },
    { id:'ltc', name:'Litecoin', symbol:'LTC', kind:'ltc',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/ltc.svg',
      endpoints:[
        { url:'https://litecoinspace.org/api', type:'utxo' },
        { url:'https://api.blockcypher.com/v1/ltc/main', type:'blockcypher_ltc' },
        { url:'https://chain.so/api/v2/get_address_balance/LTC', type:'chainso' },
      ],
    },
    { id:'eth', name:'Ethereum', symbol:'ETH', kind:'evm',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/eth.svg',
      endpoints:[
        { url:'https://ethereum-rpc.publicnode.com', type:'evm' },
        { url:'https://rpc.ankr.com/eth', type:'evm' },
        { url:'https://eth.llamarpc.com', type:'evm' },
        { url:'https://1rpc.io/eth', type:'evm' },
        { url:'https://eth.drpc.org', type:'evm' },
      ],
    },
    { id:'bnb', name:'BNB Chain', symbol:'BNB', kind:'evm',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/bnb.svg',
      endpoints:[
        { url:'https://bsc-rpc.publicnode.com', type:'evm' },
        { url:'https://bsc-dataseed.binance.org', type:'evm' },
        { url:'https://bsc-dataseed1.defibit.io', type:'evm' },
        { url:'https://bsc.drpc.org', type:'evm' },
        { url:'https://1rpc.io/bnb', type:'evm' },
      ],
    },
    { id:'pol', name:'Polygon', symbol:'POL', kind:'evm',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/matic.svg',
      endpoints:[
        { url:'https://polygon-bor-rpc.publicnode.com', type:'evm' },
        { url:'https://polygon-rpc.com', type:'evm' },
        { url:'https://1rpc.io/matic', type:'evm' },
        { url:'https://polygon.drpc.org', type:'evm' },
        { url:'https://rpc.ankr.com/polygon', type:'evm' },
      ],
    },
    { id:'sol', name:'Solana', symbol:'SOL', kind:'sol',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/sol.svg',
      endpoints:[
        { url:'https://api.mainnet-beta.solana.com', type:'sol_rpc' },
        { url:'https://solana-rpc.publicnode.com', type:'sol_rpc' },
        { url:'https://solana-api.projectserum.com', type:'sol_rpc' },
        { url:'https://rpc.ankr.com/solana', type:'sol_rpc' },
        { url:'https://solana.drpc.org', type:'sol_rpc' },
      ],
    },
    { id:'trx', name:'Tron', symbol:'TRX', kind:'trx',
      icon:'https://cdn.jsdelivr.net/gh/spothq/cryptocurrency-icons@master/svg/color/trx.svg',
      endpoints:[
        { url:'https://api.trongrid.io', type:'trx_api' },
        { url:'https://api.tronstack.io', type:'trx_api' },
        { url:'https://trx.api.tronlink.org', type:'trx_api' },
      ],
    },
  ];

  // ============================================================
  // 3. STATE + RPC rotation health
  // ============================================================
  const state = {
    running: false, generated: 0, checked: 0,
    queue: [], maxQueue: 200,
    foundWallets: [], emptyWallets: [], maxEmpty: 5,
    maxWorkers: 16,
  };

  // Per-network endpoint rotation state
  // { networkId: { endpointIndex, health: [{fails, permanent, cooldownUntil}] } }
  const endpointHealth = {};
  function ensureHealth(net) {
    if (endpointHealth[net.id]) return endpointHealth[net.id];
    const h = {
      index: 0,
      health: net.endpoints.map(() => ({ fails: 0, permanent: false, cooldownUntil: 0 })),
    };
    endpointHealth[net.id] = h;
    return h;
  }

  // Pick the next healthy endpoint for a network (round-robin + cooldown skipping)
  function pickEndpoint(net) {
    const h = ensureHealth(net);
    const now = Date.now();
    const N = net.endpoints.length;
    for (let i = 0; i < N; i++) {
      const idx = (h.index + i) % N;
      const eh = h.health[idx];
      if (eh.permanent) continue;
      if (eh.cooldownUntil > now) continue;
      h.index = (idx + 1) % N; // advance for next call
      return { endpoint: net.endpoints[idx], idx };
    }
    // No healthy endpoint
    return null;
  }

  function recordSuccess(net, idx) {
    const h = ensureHealth(net);
    h.health[idx].fails = 0;
  }

  function recordFailure(net, idx) {
    const h = ensureHealth(net);
    const eh = h.health[idx];
    eh.fails++;
    if (eh.fails >= 3 && eh.fails < 6) {
      // 10-minute cooldown
      eh.cooldownUntil = Date.now() + 10 * 60 * 1000;
      logLine(`[RPC] ${net.symbol} endpoint #${idx+1} → cooling down 10min`, 'warning');
    } else if (eh.fails >= 6) {
      eh.permanent = true;
      logLine(`[RPC] ${net.symbol} endpoint #${idx+1} → permanent shutdown`, 'warning');
    }
  }

  // ============================================================
  // 4. DOM
  // ============================================================
  const $ = (s) => document.querySelector(s);
  const consoleEl = $('#console-window');
  const scanBtn = $('#scan-btn');
  const scanText = $('#scan-text');
  const scanIcon = $('#scan-icon');
  const statusPill = $('#status-pill');
  const statusText = $('#status-text');
  const foundList = $('#found-list');
  const emptyList = $('#empty-list');
  const foundCount = $('#found-count');
  const emptyCount = $('#empty-count');
  const networkGrid = $('#network-grid');
  const networkCount = $('#network-count');
  const toast = $('#toast');

  function buildNetworkGrid() {
    networkGrid.innerHTML = NETWORKS.map(n => `
      <div class="network-card" title="${n.name}">
        <div class="network-icon">
          <span class="network-status" data-net="${n.id}"></span>
          <img src="${n.icon}" alt="${n.symbol}" onerror="this.style.display='none'">
        </div>
      </div>`).join('');
    networkCount.textContent = `${NETWORKS.length} chains connected`;
  }

  function setNetworkStatus(s) {
    document.querySelectorAll('.network-status').forEach(el => {
      el.className = 'network-status ' + (s==='running'?'running':s==='checking'?'checking':'');
    });
  }

  function setStatus(l, c) { statusText.textContent = l; statusPill.className = 'console-status ' + (c||''); }

  function logLine(t, c) {
    const line = document.createElement('div');
    line.className = 'console-line ' + (c||'system');
    line.textContent = t;
    consoleEl.appendChild(line);
    while (consoleEl.children.length > 200) consoleEl.removeChild(consoleEl.firstChild);
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function logPhrase(m) {
    const line = document.createElement('div');
    line.className = 'console-line phrase';
    line.innerHTML = `<span class="muted">#${state.generated}</span> ${escapeHtml(m)} <span class="cs-ok">✓</span>`;
    consoleEl.appendChild(line);
    while (consoleEl.children.length > 200) consoleEl.removeChild(consoleEl.firstChild);
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#039;');
  }

  function showToast(m) {
    toast.textContent = m;
    toast.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(()=>toast.classList.remove('show'), 2200);
  }

  // ============================================================
  // 5. ADDRESS DERIVATION
  // ============================================================
  function deriveBtcLike(mnemonic, coin) {
    try {
      const bip39 = window.scureBip39, bip32 = window.scureBip32, btc = window.scureBtcSigner;
      if (!bip39 || !bip32 || !btc) return null;
      const seed = bip39.mnemonicToSeedSync(mnemonic);
      const root = bip32.HDKey.fromMasterSeed(seed);
      const path = coin === 'ltc' ? "m/84'/2'/0'/0/0" : "m/84'/0'/0'/0/0";
      const child = root.derive(path);
      const net = coin === 'ltc' ? {
        bech32: 'ltc', pubKeyHash: 0x30, scriptHash: 0x32, wif: 0xb0,
        bip32: { public: 0x0488b21e, private: 0x0488ade4 },
      } : btc.NETWORK;
      const { address } = btc.p2wpkh(child.publicKey, net);
      return address;
    } catch (e) { console.warn(coin + ' derive err:', e.message); return null; }
  }

  function deriveEvmAddress(mnemonic) {
    try { return ethers.Wallet.fromPhrase(mnemonic).address; }
    catch (_) { return null; }
  }

  function deriveSolAddress(mnemonic) {
    try {
      const sol = window.solanaWeb3;
      const b39 = window.scureBip39;
      if (!sol || !b39) return null;
      const seed = b39.mnemonicToSeedSync(mnemonic);
      const kp = sol.Keypair.fromSeed(seed.slice(0, 32));
      return kp.publicKey.toBase58();
    } catch (e) { console.warn('SOL derive err:', e.message); return null; }
  }

  function deriveTrxAddress(mnemonic) {
    try {
      const tw = window.TronWeb || (window.tronWeb && window.tronWeb.default);
      if (!tw) return null;
      const wallet = tw.fromMnemonic(mnemonic);
      return wallet.address.base58;
    } catch (e) { console.warn('TRX derive err:', e.message); return null; }
  }

  function deriveAddress(net, mnemonic) {
    switch (net.kind) {
      case 'btc': return deriveBtcLike(mnemonic, 'btc');
      case 'ltc': return deriveBtcLike(mnemonic, 'ltc');
      case 'evm': return deriveEvmAddress(mnemonic);
      case 'sol': return deriveSolAddress(mnemonic);
      case 'trx': return deriveTrxAddress(mnemonic);
      default: return null;
    }
  }

  // ============================================================
  // 6. BALANCE CHECK — returns { status: 'ok'|'fail'|'tx'|'balance', balance }
  // ============================================================
  async function fetchWithTimeout(url, opts = {}, ms = 6000) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), ms);
    try {
      const r = await fetch(url, { ...opts, signal: ctrl.signal });
      clearTimeout(t);
      return r;
    } catch (e) { clearTimeout(t); throw e; }
  }

  async function checkEvm(addr, rpcUrl) {
    try {
      const provider = new ethers.JsonRpcProvider(rpcUrl, undefined, {
        staticNetwork: true, batchMaxCount: 1, batchStallTime: 0,
      });
      const bal = await Promise.race([
        provider.getBalance(addr),
        new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 5000)),
      ]);
      const eth = parseFloat(ethers.formatEther(bal));
      if (eth > 0) return { status: 'balance', balance: eth.toFixed(8) };
      // Check nonce / tx count to see if wallet has activity
      try {
        const nonce = await Promise.race([
          provider.getTransactionCount(addr),
          new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 4000)),
        ]);
        if (nonce > 0) return { status: 'tx', balance: '0.00000000' };
      } catch (_) {}
      return { status: 'ok', balance: '0.00000000' };
    } catch (e) {
      return { status: 'fail', balance: null };
    }
  }

  async function checkUtxo(addr, endpoint) {
    try {
      const ep = endpoint;
      if (ep.type === 'utxo') {
        const r = await fetchWithTimeout(`${ep.url}/address/${addr}`);
        if (!r.ok) return { status: 'fail' };
        const j = await r.json();
        const funded = (j.chain_stats?.funded_txo_sum||0) - (j.chain_stats?.spent_txo_sum||0);
        const txs = (j.chain_stats?.tx_count || 0);
        const bal = funded / 1e8;
        if (bal > 0) return { status: 'balance', balance: bal.toFixed(8) };
        if (txs > 0) return { status: 'tx', balance: '0.00000000' };
        return { status: 'ok', balance: '0.00000000' };
      }
      if (ep.type === 'blockchain_info') {
        const r = await fetchWithTimeout(`${ep.url}/rawaddr/${addr}?limit=0`);
        if (!r.ok) return { status: 'fail' };
        const j = await r.json();
        const bal = (j.final_balance || 0) / 1e8;
        const txs = (j.n_tx || 0);
        if (bal > 0) return { status: 'balance', balance: bal.toFixed(8) };
        if (txs > 0) return { status: 'tx', balance: '0.00000000' };
        return { status: 'ok', balance: '0.00000000' };
      }
      if (ep.type === 'blockcypher_btc' || ep.type === 'blockcypher_ltc') {
        const r = await fetchWithTimeout(`${ep.url}/addrs/${addr}/balance`);
        if (!r.ok) return { status: 'fail' };
        const j = await r.json();
        const bal = (j.balance || 0) / 1e8;
        const txs = (j.n_tx || 0);
        if (bal > 0) return { status: 'balance', balance: bal.toFixed(8) };
        if (txs > 0) return { status: 'tx', balance: '0.00000000' };
        return { status: 'ok', balance: '0.00000000' };
      }
      if (ep.type === 'btccom') {
        const r = await fetchWithTimeout(`${ep.url}/${addr}`);
        if (!r.ok) return { status: 'fail' };
        const j = await r.json();
        const data = j.data || {};
        const bal = (data.balance || 0) / 1e8;
        const txs = (data.received || 0);
        if (bal > 0) return { status: 'balance', balance: bal.toFixed(8) };
        if (txs > 0) return { status: 'tx', balance: '0.00000000' };
        return { status: 'ok', balance: '0.00000000' };
      }
      if (ep.type === 'chainso') {
        const r = await fetchWithTimeout(`${ep.url}/${addr}`);
        if (!r.ok) return { status: 'fail' };
        const j = await r.json();
        const bal = parseFloat(j.data?.confirmed_balance || 0);
        const txs = parseInt(j.data?.received_value || 0);
        if (bal > 0) return { status: 'balance', balance: bal.toFixed(8) };
        if (txs > 0) return { status: 'tx', balance: '0.00000000' };
        return { status: 'ok', balance: '0.00000000' };
      }
      return { status: 'fail' };
    } catch (e) {
      return { status: 'fail' };
    }
  }

  async function checkSol(addr, endpoint) {
    try {
      const r = await fetchWithTimeout(endpoint.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getBalance', params: [addr] }),
      });
      if (!r.ok) return { status: 'fail' };
      const j = await r.json();
      if (j.error) return { status: 'fail' };
      const lamports = j.result?.value || 0;
      const sol = lamports / 1e9;
      if (sol > 0) return { status: 'balance', balance: sol.toFixed(9) };
      // Check signatures for tx history
      try {
        const r2 = await fetchWithTimeout(endpoint.url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'getSignaturesForAddress', params: [addr, { limit: 1 }] }),
        });
        const j2 = await r2.json();
        if (Array.isArray(j2.result) && j2.result.length > 0) {
          return { status: 'tx', balance: '0.000000000' };
        }
      } catch (_) {}
      return { status: 'ok', balance: '0.000000000' };
    } catch (e) {
      return { status: 'fail' };
    }
  }

  async function checkTrx(addr, endpoint) {
    try {
      const r = await fetchWithTimeout(`${endpoint.url}/v1/accounts/${addr}`);
      if (!r.ok) return { status: 'fail' };
      const j = await r.json();
      const data = (j.data && j.data[0]) || {};
      const trx = (data.balance || 0) / 1e6;
      const txs = (data.transactions_out || 0) + (data.transactions_in || 0);
      if (trx > 0) return { status: 'balance', balance: trx.toFixed(6) };
      if (txs > 0) return { status: 'tx', balance: '0.000000' };
      return { status: 'ok', balance: '0.000000' };
    } catch (e) {
      return { status: 'fail' };
    }
  }

  async function checkBalance(net, addr) {
    const picked = pickEndpoint(net);
    if (!picked) return { status: 'fail', balance: null };
    const { endpoint, idx } = picked;

    let result;
    try {
      if (net.kind === 'evm') result = await checkEvm(addr, endpoint.url);
      else if (net.kind === 'sol') result = await checkSol(addr, endpoint);
      else if (net.kind === 'trx') result = await checkTrx(addr, endpoint);
      else result = await checkUtxo(addr, endpoint);
    } catch (e) {
      result = { status: 'fail' };
    }

    if (result.status === 'fail') recordFailure(net, idx);
    else recordSuccess(net, idx);

    return result;
  }

  // ============================================================
  // 7. QUEUE / WORKERS
  // ============================================================
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));

  async function processItem(item) {
    // We keep the most significant result across all networks for this mnemonic
    let displayResult = null;
    let displayNet = null;

    for (const net of NETWORKS) {
      let addr = item.addresses[net.id];
      if (!addr) { addr = deriveAddress(net, item.mnemonic); item.addresses[net.id] = addr; }
      if (!addr) continue;

      const res = await checkBalance(net, addr);
      state.checked++;

      if (res.status === 'balance' && parseFloat(res.balance) > 0) {
        // FOUND — highest priority
        state.foundWallets.unshift({
          network: net, mnemonic: item.mnemonic, address: addr, balance: res.balance
        });
        renderFound();
        logLine(`[FOUND] ${net.symbol} • ${res.balance} • ${addr}`, 'found-line');
        showToast(`Found ${net.symbol} wallet!`);
        return;
      }

      // For display purposes: keep the most "interesting" result
      // priority: balance > tx > ok > fail
      const priority = { balance: 4, tx: 3, ok: 2, fail: 1 };
      if (!displayResult || priority[res.status] > priority[displayResult.status]) {
        displayResult = res;
        displayNet = net;
      }
    }

    if (displayNet) {
      state.emptyWallets.unshift({
        mnemonic: item.mnemonic,
        addresses: item.addresses,
        displayNetId: displayNet.id,
        status: displayResult.status,
        balance: displayResult.balance,
      });
      if (state.emptyWallets.length > state.maxEmpty) state.emptyWallets.length = state.maxEmpty;
      renderEmpty();
    }
  }

  async function workerLoop() {
    while (state.running) {
      if (state.queue.length === 0) { await sleep(50); continue; }
      const item = state.queue.shift();
      if (!item) continue;
      try { await processItem(item); } catch (_) {}
    }
  }

  async function generatorLoop() {
    while (state.running) {
      if (state.queue.length >= state.maxQueue) { await sleep(20); continue; }
      const mnemonic = generateMnemonic();
      if (!mnemonic || !validateMnemonic(mnemonic)) continue;
      state.generated++;
      logPhrase(mnemonic);
      state.queue.push({ mnemonic, addresses: {} });
      await sleep(20);
    }
  }

  // ============================================================
  // 8. RENDER
  // ============================================================
  function shorten(s){ return !s ? '' : (s.length > 16 ? s.slice(0,8)+'...'+s.slice(-6) : s); }

  function renderFound() {
    foundCount.textContent = `${state.foundWallets.length} found`;
    if (state.foundWallets.length === 0) {
      foundList.innerHTML = `
        <div class="empty-box">
          <div class="empty-box-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/></svg>
          </div>
          <div>
            <div class="empty-box-title">No addresses found</div>
            <div class="empty-box-desc">Wallets with non-zero balance will appear here.</div>
          </div>
        </div>`;
      return;
    }
    foundList.innerHTML = state.foundWallets.map((w,i) => `
      <div class="found-card" data-found-idx="${i}">
        <div class="found-card-head">
          <div class="found-card-icon"><img src="${w.network.icon}" alt=""></div>
          <div class="found-card-info">
            <div class="found-card-net">${escapeHtml(w.network.name)} • ${escapeHtml(w.network.symbol)}</div>
            <div class="found-card-bal">${escapeHtml(w.balance)} ${escapeHtml(w.network.symbol)}</div>
            <div class="found-card-usd">${escapeHtml(shorten(w.address))}</div>
          </div>
        </div>
        <div class="found-card-phrase">${escapeHtml(w.mnemonic)}</div>
      </div>`).join('');
  }

  function renderEmpty() {
    emptyCount.textContent = `${state.emptyWallets.length} / ${state.maxEmpty}`;
    emptyList.innerHTML = state.emptyWallets.map(w => {
      const net = NETWORKS.find(n => n.id === w.displayNetId);
      if (!net) return '';
      const balClass = w.status === 'balance' ? 'green'
                     : w.status === 'tx'      ? 'gold'
                     : w.status === 'ok'      ? 'blue'
                     : 'red';
      const balText = w.status === 'fail' ? 'ERR'
                    : (w.balance || '0.00');
      return `
        <div class="empty-card">
          <div class="empty-card-icon"><img src="${net.icon}" alt=""></div>
          <div class="empty-card-main">
            <div class="empty-card-net">${escapeHtml(net.name)}</div>
            <div class="empty-card-addr">${escapeHtml(shorten(w.addresses[net.id]))}</div>
          </div>
          <div class="empty-card-bal ${balClass}">${escapeHtml(balText)}</div>
        </div>`;
    }).join('');
  }

  // ============================================================
  // 9. START / STOP
  // ============================================================
  function startScanner() {
    if (state.running) return;
    state.running = true;
    scanBtn.classList.add('stop');
    scanText.textContent = 'STOP';
    scanIcon.innerHTML = '<rect x="6" y="6" width="12" height="12" rx="1"></rect>';
    setStatus('Running', 'running');
    setNetworkStatus('running');
    logLine('Scanner started.', 'verified');
    generatorLoop().catch(console.error);
    for (let i=0;i<state.maxWorkers;i++) workerLoop().catch(console.error);
  }

  function stopScanner() {
    if (!state.running) return;
    state.running = false;
    scanBtn.classList.remove('stop');
    scanText.textContent = 'START SCAN';
    scanIcon.innerHTML = '<path d="m8 5 11 7-11 7V5Z"></path>';
    setStatus('Stopped');
    setNetworkStatus('stopped');
    logLine('Scanner stopped.', 'warning');
  }

  scanBtn.addEventListener('click', () => state.running ? stopScanner() : startScanner());

  // ============================================================
  // 10. WALLET MODAL
  // ============================================================
  const modal = $('#wallet-modal');
  const modalIcon = $('#modal-icon');
  const modalName = $('#modal-name');
  const modalAddress = $('#modal-address-text');
  const modalPhrase = $('#modal-phrase');
  const modalCopyBtn = $('#modal-copy-btn');
  let currentModalWallet = null;

  function openWalletModal(w) {
    currentModalWallet = w;
    modalIcon.src = w.network.icon;
    modalName.textContent = `${w.network.name} (${w.network.symbol})`;
    modalAddress.textContent = w.address;
    modalPhrase.innerHTML = w.mnemonic.split(' ').map((word,i) => `
      <div class="wallet-phrase-word">
        <span class="idx">${i+1}</span>
        <span class="word">${escapeHtml(word)}</span>
      </div>`).join('');
    modal.classList.add('open');
    modal.setAttribute('aria-hidden','false');
  }

  function closeWalletModal() {
    currentModalWallet = null;
    modal.classList.remove('open');
    modal.setAttribute('aria-hidden','true');
  }

  foundList.addEventListener('click', e => {
    const card = e.target.closest('[data-found-idx]');
    if (!card) return;
    const idx = parseInt(card.getAttribute('data-found-idx'),10);
    const w = state.foundWallets[idx];
    if (w) openWalletModal(w);
  });

  modal.addEventListener('click', e => {
    if (e.target.closest('[data-close]')) closeWalletModal();
  });

  $('#modal-address').addEventListener('click', async () => {
    if (!currentModalWallet) return;
    try { await navigator.clipboard.writeText(currentModalWallet.address); showToast('Address copied'); }
    catch(_) { showToast('Copy failed'); }
  });

  modalCopyBtn.addEventListener('click', async () => {
    if (!currentModalWallet) return;
    try { await navigator.clipboard.writeText(currentModalWallet.mnemonic); showToast('Recovery phrase copied'); }
    catch(_) { showToast('Copy failed'); }
  });

  // ============================================================
  // 11. INIT
  // ============================================================
  function init() {
    if (BIP39_WORDS.length !== 2048) {
      logLine('ERROR: wordlist not loaded (' + BIP39_WORDS.length + ' words)', 'warning');
      return;
    }
    if (typeof ethers === 'undefined') {
      logLine('ERROR: ethers not loaded', 'warning');
      return;
    }
    buildNetworkGrid();
    renderFound();
    renderEmpty();
    setNetworkStatus('stopped');
    logLine('Ready. Wordlist: ' + BIP39_WORDS.length + ' words.', 'verified');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();