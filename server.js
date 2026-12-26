'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const QUESTIONS = [
  {
    prompt: 'Which port does DNS normally use?',
    options: ['21', '53', '80', '443'],
    correctIndex: 1,
  },
  {
    prompt: 'Which port does HTTPS normally use?',
    options: ['22', '25', '443', '8080'],
    correctIndex: 2,
  },
  {
    prompt: 'Which transport protocol provides reliable, ordered delivery?',
    options: ['UDP', 'TCP', 'ICMP', 'ARP'],
    correctIndex: 1,
  },
  {
    prompt: 'At which OSI layer does IP operate?',
    options: ['Physical', 'Data link', 'Network', 'Application'],
    correctIndex: 2,
  },
  {
    prompt: 'What does ARP resolve?',
    options: [
      'A hostname to an IP address',
      'An IP address to a MAC address',
      'A port to a process',
      'A URL to a route',
    ],
    correctIndex: 1,
  },
  {
    prompt: 'What is the first message in the DHCP DORA sequence?',
    options: ['Offer', 'Request', 'Discover', 'Acknowledgement'],
    correctIndex: 2,
  },
  {
    prompt: 'How many usable host addresses are in an IPv4 /24 network?',
    options: ['64', '128', '254', '256'],
    correctIndex: 2,
  },
  {
    prompt: 'Which HTTP method is normally used to retrieve a resource?',
    options: ['POST', 'GET', 'PATCH', 'DELETE'],
    correctIndex: 1,
  },
  {
    prompt: 'What does TLS primarily add to a network connection?',
    options: [
      'Compression only',
      'Encryption and peer authentication',
      'Faster routing',
      'Automatic IP assignment',
    ],
    correctIndex: 1,
  },
  {
    prompt: 'Which device forwards packets between different IP networks?',
    options: ['Hub', 'Repeater', 'Router', 'Patch panel'],
    correctIndex: 2,
  },
];

// Demo-only accounts for the hardened track. These are printed in the UI and
// README so the lab works without setup. Never reuse this pattern in a real
// deployment; real systems need hashed credentials or an identity provider.
const DEMO_ACCOUNTS = new Map([
  ['LAB001', { name: 'Demo Student One', accessCode: 'lab-pass-001' }],
  ['LAB002', { name: 'Demo Student Two', accessCode: 'lab-pass-002' }],
]);

const STATIC_FILES = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/app.js', { file: 'app.js', type: 'text/javascript; charset=utf-8' }],
  ['/styles.css', { file: 'styles.css', type: 'text/css; charset=utf-8' }],
]);

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function setSecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    if (!contentType.startsWith('application/json')) {
      const error = new Error('Content-Type must be application/json');
      error.status = 415;
      reject(error);
      return;
    }

    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 64 * 1024) {
        const error = new Error('Request body is too large');
        error.status = 413;
        reject(error);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        const error = new Error('Request body must be valid JSON');
        error.status = 400;
        reject(error);
      }
    });
    req.on('error', reject);
  });
}

function cleanText(value, maxLength) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : '';
}

function validAnswers(value) {
  return (
    Array.isArray(value) &&
    value.length === QUESTIONS.length &&
    value.every(
      (answer) =>
        answer === null ||
        (Number.isInteger(answer) && answer >= 0 && answer < 4),
    )
  );
}

function scoreAnswers(answers) {
  return answers.reduce(
    (score, answer, index) =>
      score + (answer === QUESTIONS[index].correctIndex ? 1 : 0),
    0,
  );
}

function publicQuestions(includeAnswers) {
  return QUESTIONS.map((question, index) => {
    const result = {
      id: index + 1,
      prompt: question.prompt,
      options: [...question.options],
    };
    if (includeAnswers) result.correctIndex = question.correctIndex;
    return result;
  });
}

function createServer(options = {}) {
  const durationMs = options.durationMs ?? 10 * 60 * 1000;
  const secret =
    options.secret || process.env.LAB_SECRET || crypto.randomBytes(32).toString('hex');

  let nextVulnerableId = 1001;
  const vulnerableAttempts = new Map();
  const secureAttempts = new Map();
  const secureAttemptByUser = new Map();
  const authFailures = new Map();

  function signToken(payload) {
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto
      .createHmac('sha256', secret)
      .update(encoded)
      .digest('base64url');
    return `${encoded}.${signature}`;
  }

  function verifyToken(token) {
    if (typeof token !== 'string' || !token.includes('.')) return null;
    const [encoded, signature] = token.split('.');
    const expected = crypto
      .createHmac('sha256', secret)
      .update(encoded)
      .digest('base64url');
    const givenBuffer = Buffer.from(signature || '');
    const expectedBuffer = Buffer.from(expected);
    if (
      givenBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(givenBuffer, expectedBuffer)
    ) {
      return null;
    }
    try {
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
      if (!payload.sub || !payload.attemptId || payload.exp <= Date.now()) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function bearerPayload(req) {
    const header = String(req.headers.authorization || '');
    if (!header.startsWith('Bearer ')) return null;
    return verifyToken(header.slice('Bearer '.length));
  }

  function tooManyAuthFailures(req, usn) {
    const key = `${req.socket.remoteAddress || 'local'}:${usn}`;
    const now = Date.now();
    const recent = (authFailures.get(key) || []).filter(
      (time) => now - time < 15 * 60 * 1000,
    );
    authFailures.set(key, recent);
    return recent.length >= 10;
  }

  function recordAuthFailure(req, usn) {
    const key = `${req.socket.remoteAddress || 'local'}:${usn}`;
    const recent = authFailures.get(key) || [];
    recent.push(Date.now());
    authFailures.set(key, recent);
  }

  async function handleVulnerableStart(req, res) {
    const body = await readJson(req);
    const usn = cleanText(body.usn, 32);
    const name = cleanText(body.name, 80);
    if (!usn || !name) {
      sendJson(res, 400, { error: 'USN and name are required' });
      return;
    }

    // Intentional lab flaws: no authentication, predictable IDs, and the
    // correct answers are sent to the browser.
    const attempt = {
      id: nextVulnerableId++,
      usn,
      name,
      quiz: 'Networking Basics',
      startedAt: new Date().toISOString(),
      submittedAt: null,
      answers: null,
      score: null,
      elapsedSeconds: null,
    };
    vulnerableAttempts.set(String(attempt.id), attempt);

    sendJson(res, 201, {
      mode: 'vulnerable',
      attemptId: attempt.id,
      usn,
      name,
      quiz: attempt.quiz,
      durationSeconds: Math.round(durationMs / 1000),
      questions: publicQuestions(true),
    });
  }

  async function handleVulnerableSubmit(req, res) {
    const body = await readJson(req);
    const attempt = vulnerableAttempts.get(String(body.attemptId));
    if (!attempt) {
      sendJson(res, 404, { error: 'Attempt not found' });
      return;
    }
    if (!validAnswers(body.answers)) {
      sendJson(res, 400, { error: 'Answers must contain 10 values from 0 to 3 or null' });
      return;
    }

    // Intentional lab flaws: the server trusts a client-supplied score and
    // elapsed time, has no expiry check, and allows repeat submissions to
    // overwrite the previous result.
    attempt.answers = body.answers;
    attempt.score =
      typeof body.score === 'number' && Number.isFinite(body.score)
        ? body.score
        : scoreAnswers(body.answers);
    attempt.elapsedSeconds =
      typeof body.elapsedSeconds === 'number' ? body.elapsedSeconds : null;
    attempt.submittedAt = new Date().toISOString();

    sendJson(res, 200, {
      mode: 'vulnerable',
      attemptId: attempt.id,
      usn: attempt.usn,
      name: attempt.name,
      score: attempt.score,
      total: QUESTIONS.length,
      elapsedSeconds: attempt.elapsedSeconds,
      submittedAt: attempt.submittedAt,
    });
  }

  function handleVulnerableResult(req, res, attemptId) {
    const attempt = vulnerableAttempts.get(attemptId);
    if (!attempt) {
      sendJson(res, 404, { error: 'Attempt not found' });
      return;
    }
    // Intentional lab flaw: anyone who guesses an ID can read the result.
    sendJson(res, 200, {
      mode: 'vulnerable',
      attemptId: attempt.id,
      usn: attempt.usn,
      name: attempt.name,
      score: attempt.score,
      total: QUESTIONS.length,
      answers: attempt.answers,
      submittedAt: attempt.submittedAt,
    });
  }

  async function handleSecureStart(req, res) {
    const body = await readJson(req);
    const usn = cleanText(body.usn, 32).toUpperCase();
    const accessCode = cleanText(body.accessCode, 80);
    const account = DEMO_ACCOUNTS.get(usn);

    if (tooManyAuthFailures(req, usn)) {
      sendJson(res, 429, { error: 'Too many failed sign-in attempts. Reset the lab or wait.' });
      return;
    }
    if (!account || account.accessCode !== accessCode) {
      recordAuthFailure(req, usn);
      sendJson(res, 401, { error: 'Invalid USN or access code' });
      return;
    }
    if (secureAttemptByUser.has(usn)) {
      sendJson(res, 409, {
        error: 'This demo account already has an attempt. Use Reset lab to practise again.',
      });
      return;
    }

    const now = Date.now();
    const attempt = {
      id: crypto.randomUUID(),
      usn,
      name: account.name,
      quiz: 'Networking Basics',
      startedAt: now,
      expiresAt: now + durationMs,
      submittedAt: null,
      answers: null,
      score: null,
    };
    secureAttempts.set(attempt.id, attempt);
    secureAttemptByUser.set(usn, attempt.id);

    const token = signToken({
      sub: usn,
      attemptId: attempt.id,
      // The token outlives the answering window so the student can still
      // retrieve the result, while submit checks the attempt expiry itself.
      exp: attempt.expiresAt + 60 * 60 * 1000,
    });

    sendJson(res, 201, {
      mode: 'secure',
      attemptId: attempt.id,
      token,
      usn,
      name: account.name,
      quiz: attempt.quiz,
      durationSeconds: Math.round(durationMs / 1000),
      expiresAt: new Date(attempt.expiresAt).toISOString(),
      questions: publicQuestions(false),
    });
  }

  function authorizeSecureAttempt(req, res, attemptId) {
    const payload = bearerPayload(req);
    if (!payload) {
      sendJson(res, 401, { error: 'A valid attempt token is required' });
      return null;
    }
    const attempt = secureAttempts.get(attemptId);
    if (!attempt) {
      sendJson(res, 404, { error: 'Attempt not found' });
      return null;
    }
    if (payload.attemptId !== attempt.id || payload.sub !== attempt.usn) {
      sendJson(res, 403, { error: 'This token does not own that attempt' });
      return null;
    }
    return attempt;
  }

  async function handleSecureSubmit(req, res) {
    const body = await readJson(req);
    const attempt = authorizeSecureAttempt(req, res, String(body.attemptId || ''));
    if (!attempt) return;

    if (attempt.submittedAt) {
      sendJson(res, 409, { error: 'This attempt has already been submitted' });
      return;
    }
    if (Date.now() > attempt.expiresAt) {
      sendJson(res, 410, { error: 'This attempt has expired' });
      return;
    }
    if (!validAnswers(body.answers)) {
      sendJson(res, 400, { error: 'Answers must contain 10 values from 0 to 3 or null' });
      return;
    }

    // The hardened track ignores any client-supplied score or elapsed time.
    attempt.answers = body.answers;
    attempt.score = scoreAnswers(body.answers);
    attempt.submittedAt = Date.now();

    sendJson(res, 200, {
      mode: 'secure',
      attemptId: attempt.id,
      usn: attempt.usn,
      name: attempt.name,
      score: attempt.score,
      total: QUESTIONS.length,
      submittedAt: new Date(attempt.submittedAt).toISOString(),
    });
  }

  function handleSecureResult(req, res, attemptId) {
    const attempt = authorizeSecureAttempt(req, res, attemptId);
    if (!attempt) return;
    if (!attempt.submittedAt) {
      sendJson(res, 409, { error: 'This attempt has not been submitted yet' });
      return;
    }
    sendJson(res, 200, {
      mode: 'secure',
      attemptId: attempt.id,
      usn: attempt.usn,
      name: attempt.name,
      score: attempt.score,
      total: QUESTIONS.length,
      submittedAt: new Date(attempt.submittedAt).toISOString(),
    });
  }

  function resetLab(res) {
    nextVulnerableId = 1001;
    vulnerableAttempts.clear();
    secureAttempts.clear();
    secureAttemptByUser.clear();
    authFailures.clear();
    sendJson(res, 200, { ok: true, message: 'Local lab data cleared' });
  }

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);
    const url = new URL(req.url, 'http://127.0.0.1');

    try {
      if (req.method === 'GET' && STATIC_FILES.has(url.pathname)) {
        const entry = STATIC_FILES.get(url.pathname);
        const filePath = path.join(__dirname, 'public', entry.file);
        const content = await fs.promises.readFile(filePath);
        res.writeHead(200, {
          'Content-Type': entry.type,
          'Content-Length': content.length,
          'Cache-Control': 'no-store',
        });
        res.end(content);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/health') {
        sendJson(res, 200, { ok: true, service: 'local-quiz-redteam-lab' });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/lab/reset') {
        // Local practice control only. A production quiz must never expose a
        // public reset endpoint.
        await readJson(req).catch(() => ({}));
        resetLab(res);
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/vuln/start') {
        await handleVulnerableStart(req, res);
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/vuln/submit') {
        await handleVulnerableSubmit(req, res);
        return;
      }
      const vulnerableResult = url.pathname.match(/^\/api\/vuln\/results\/([^/]+)$/);
      if (req.method === 'GET' && vulnerableResult) {
        handleVulnerableResult(req, res, decodeURIComponent(vulnerableResult[1]));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/secure/start') {
        await handleSecureStart(req, res);
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/secure/submit') {
        await handleSecureSubmit(req, res);
        return;
      }
      const secureResult = url.pathname.match(/^\/api\/secure\/results\/([^/]+)$/);
      if (req.method === 'GET' && secureResult) {
        handleSecureResult(req, res, decodeURIComponent(secureResult[1]));
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (error) {
      sendJson(res, error.status || 500, {
        error: error.status ? error.message : 'Internal server error',
      });
    }
  });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  const server = createServer();
  // Loopback only: the vulnerable track must not be reachable from the LAN
  // or the internet.
  server.listen(port, '127.0.0.1', () => {
    console.log(`Local Quiz Red-Team Lab: http://127.0.0.1:${port}`);
    console.log('Press Ctrl+C to stop it.');
  });
}

module.exports = { createServer, QUESTIONS };
