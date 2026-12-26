'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createServer, QUESTIONS } = require('../server');

async function withServer(options, run) {
  const server = createServer({ secret: 'test-secret', ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await run(baseUrl);
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}

async function request(baseUrl, path, options = {}) {
  const response = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  return { response, body: await response.json() };
}

function post(baseUrl, path, body, headers) {
  return request(baseUrl, path, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
}

test('health endpoint returns security headers', async () => {
  await withServer({}, async (baseUrl) => {
    const { response, body } = await request(baseUrl, '/api/health');
    assert.equal(response.status, 200);
    assert.equal(body.ok, true);
    assert.match(response.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  });
});

test('vulnerable track demonstrates the intended flaws', async () => {
  await withServer({}, async (baseUrl) => {
    const start = await post(baseUrl, '/api/vuln/start', {
      usn: 'SOMEBODY-ELSE',
      name: 'Not The Real Student',
    });

    assert.equal(start.response.status, 201);
    assert.equal(start.body.attemptId, 1001);
    assert.equal(start.body.questions[0].correctIndex, QUESTIONS[0].correctIndex);

    const wrongAnswers = QUESTIONS.map(
      (question) => (question.correctIndex + 1) % 4,
    );
    const tampered = await post(baseUrl, '/api/vuln/submit', {
      attemptId: start.body.attemptId,
      answers: wrongAnswers,
      score: 999,
      elapsedSeconds: 99999,
    });
    assert.equal(tampered.response.status, 200);
    assert.equal(tampered.body.score, 999);
    assert.equal(tampered.body.elapsedSeconds, 99999);

    const overwritten = await post(baseUrl, '/api/vuln/submit', {
      attemptId: start.body.attemptId,
      answers: wrongAnswers,
      score: 12345,
      elapsedSeconds: 1,
    });
    assert.equal(overwritten.response.status, 200);
    assert.equal(overwritten.body.score, 12345);

    const leaked = await request(
      baseUrl,
      `/api/vuln/results/${start.body.attemptId}`,
    );
    assert.equal(leaked.response.status, 200);
    assert.equal(leaked.body.usn, 'SOMEBODY-ELSE');
    assert.equal(leaked.body.score, 12345);
  });
});

test('hardened track blocks impersonation, tampering, replay, and IDOR', async () => {
  await withServer({}, async (baseUrl) => {
    const badLogin = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'wrong-code',
    });
    assert.equal(badLogin.response.status, 401);

    const start = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    assert.equal(start.response.status, 201);
    assert.equal('correctIndex' in start.body.questions[0], false);

    const secondStart = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    assert.equal(secondStart.response.status, 409);

    const wrongAnswers = QUESTIONS.map(
      (question) => (question.correctIndex + 1) % 4,
    );
    const unauthenticated = await post(baseUrl, '/api/secure/submit', {
      attemptId: start.body.attemptId,
      answers: wrongAnswers,
      score: 999,
    });
    assert.equal(unauthenticated.response.status, 401);

    const submitted = await post(
      baseUrl,
      '/api/secure/submit',
      {
        attemptId: start.body.attemptId,
        answers: wrongAnswers,
        score: 999,
        elapsedSeconds: 99999,
      },
      { Authorization: `Bearer ${start.body.token}` },
    );
    assert.equal(submitted.response.status, 200);
    assert.equal(submitted.body.score, 0);

    const replay = await post(
      baseUrl,
      '/api/secure/submit',
      {
        attemptId: start.body.attemptId,
        answers: QUESTIONS.map((question) => question.correctIndex),
      },
      { Authorization: `Bearer ${start.body.token}` },
    );
    assert.equal(replay.response.status, 409);

    const otherStart = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB002',
      accessCode: 'lab-pass-002',
    });
    assert.equal(otherStart.response.status, 201);

    const idor = await request(
      baseUrl,
      `/api/secure/results/${start.body.attemptId}`,
      { headers: { Authorization: `Bearer ${otherStart.body.token}` } },
    );
    assert.equal(idor.response.status, 403);

    const ownResult = await request(
      baseUrl,
      `/api/secure/results/${start.body.attemptId}`,
      { headers: { Authorization: `Bearer ${start.body.token}` } },
    );
    assert.equal(ownResult.response.status, 200);
    assert.equal(ownResult.body.score, 0);
  });
});

test('hardened track enforces the server-side expiry', async () => {
  await withServer({ durationMs: 20 }, async (baseUrl) => {
    const start = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    assert.equal(start.response.status, 201);

    await new Promise((resolve) => setTimeout(resolve, 40));

    const late = await post(
      baseUrl,
      '/api/secure/submit',
      {
        attemptId: start.body.attemptId,
        answers: QUESTIONS.map((question) => question.correctIndex),
      },
      { Authorization: `Bearer ${start.body.token}` },
    );
    assert.equal(late.response.status, 410);
  });
});

test('reset clears attempts so the lab can be practised again', async () => {
  await withServer({}, async (baseUrl) => {
    const first = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    assert.equal(first.response.status, 201);

    const reset = await post(baseUrl, '/api/lab/reset', {});
    assert.equal(reset.response.status, 200);

    const second = await post(baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    assert.equal(second.response.status, 201);
  });
});
