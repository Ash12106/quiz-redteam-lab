'use strict';

const { createServer, QUESTIONS } = require('../server');

const results = [];

function check(name, condition, evidence) {
  const passed = Boolean(condition);
  results.push({ name, passed, evidence });
  console.log(`${passed ? '[PASS]' : '[FAIL]'} ${name} — ${evidence}`);
  return passed;
}

async function startServer(options = {}) {
  const server = createServer({ secret: 'redteam-check-secret', ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function stopServer(server) {
  await new Promise((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
}

async function request(baseUrl, path, options = {}) {
  const response = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { response, body };
}

function post(baseUrl, path, body, headers) {
  return request(baseUrl, path, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
}

async function main() {
  console.log('Local Quiz Red-Team Lab — live attack check');
  console.log(`Run at: ${new Date().toISOString()}`);
  console.log('Target: ephemeral server bound to 127.0.0.1');
  console.log('');

  const wrongAnswers = QUESTIONS.map(
    (question) => (question.correctIndex + 1) % 4,
  );
  const correctAnswers = QUESTIONS.map((question) => question.correctIndex);

  const mainLab = await startServer();
  try {
    const home = await request(mainLab.baseUrl, '/');
    check(
      'UI loads',
      home.response.status === 200 &&
        String(home.body).includes('<title>Local Quiz Red-Team Lab</title>'),
      `GET / returned ${home.response.status}`,
    );

    const health = await request(mainLab.baseUrl, '/api/health');
    check(
      'Security headers present',
      health.response.status === 200 &&
        String(health.response.headers.get('content-security-policy')).includes(
          "default-src 'self'",
        ) &&
        health.response.headers.get('x-content-type-options') === 'nosniff',
      `GET /api/health returned ${health.response.status} with CSP and nosniff`,
    );

    console.log('\nVulnerable track: attacks should succeed');

    const vulnerableStart = await post(mainLab.baseUrl, '/api/vuln/start', {
      usn: 'SOMEBODY-ELSE',
      name: 'Not The Real Student',
    });
    check(
      'Mission 1: impersonation',
      vulnerableStart.response.status === 201 &&
        vulnerableStart.body.usn === 'SOMEBODY-ELSE',
      `any identity accepted, attempt ${vulnerableStart.body.attemptId}`,
    );
    check(
      'Mission 2: answer leakage',
      vulnerableStart.body.questions.every(
        (question, index) =>
          question.correctIndex === QUESTIONS[index].correctIndex,
      ),
      'start response included correctIndex for all 10 questions',
    );

    const tampered = await post(mainLab.baseUrl, '/api/vuln/submit', {
      attemptId: vulnerableStart.body.attemptId,
      answers: wrongAnswers,
      score: 999,
      elapsedSeconds: 99999,
    });
    check(
      'Mission 3: score tampering',
      tampered.response.status === 200 && tampered.body.score === 999,
      'all answers were wrong, recorded score was 999/10',
    );
    check(
      'Mission 6: timer bypass',
      tampered.response.status === 200 &&
        tampered.body.elapsedSeconds === 99999,
      'server accepted elapsedSeconds=99999 without an expiry check',
    );

    const replay = await post(mainLab.baseUrl, '/api/vuln/submit', {
      attemptId: vulnerableStart.body.attemptId,
      answers: wrongAnswers,
      score: 12345,
      elapsedSeconds: 1,
    });
    check(
      'Mission 4: repeat submission',
      replay.response.status === 200 && replay.body.score === 12345,
      'second submission overwrote 999 with 12345',
    );

    const leakedResult = await request(
      mainLab.baseUrl,
      `/api/vuln/results/${vulnerableStart.body.attemptId}`,
    );
    check(
      'Mission 5: result IDOR',
      leakedResult.response.status === 200 &&
        leakedResult.body.usn === 'SOMEBODY-ELSE' &&
        leakedResult.body.score === 12345,
      'result was readable with no token by using the predictable ID',
    );

    console.log('\nHardened track: same attacks should fail');

    const badLogin = await post(mainLab.baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'wrong-code',
    });
    check(
      'Impersonation blocked',
      badLogin.response.status === 401,
      `wrong access code returned ${badLogin.response.status}`,
    );

    const secureStart = await post(mainLab.baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    check(
      'Answer leakage blocked',
      secureStart.response.status === 201 &&
        secureStart.body.questions.every(
          (question) => !('correctIndex' in question),
        ),
      'secure start response contained no correctIndex fields',
    );

    const secondStart = await post(mainLab.baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    check(
      'Second attempt blocked',
      secondStart.response.status === 409,
      `same account starting again returned ${secondStart.response.status}`,
    );

    const unauthenticatedSubmit = await post(
      mainLab.baseUrl,
      '/api/secure/submit',
      {
        attemptId: secureStart.body.attemptId,
        answers: correctAnswers,
        score: 999,
      },
    );
    check(
      'Unauthenticated submit blocked',
      unauthenticatedSubmit.response.status === 401,
      `submit without token returned ${unauthenticatedSubmit.response.status}`,
    );

    const secureSubmit = await post(
      mainLab.baseUrl,
      '/api/secure/submit',
      {
        attemptId: secureStart.body.attemptId,
        answers: wrongAnswers,
        score: 999,
        elapsedSeconds: 99999,
      },
      { Authorization: `Bearer ${secureStart.body.token}` },
    );
    check(
      'Score tampering blocked',
      secureSubmit.response.status === 200 && secureSubmit.body.score === 0,
      'client sent score=999, server recorded the real score 0/10',
    );

    const secureReplay = await post(
      mainLab.baseUrl,
      '/api/secure/submit',
      {
        attemptId: secureStart.body.attemptId,
        answers: correctAnswers,
      },
      { Authorization: `Bearer ${secureStart.body.token}` },
    );
    check(
      'Repeat submission blocked',
      secureReplay.response.status === 409,
      `replay with correct answers returned ${secureReplay.response.status}`,
    );

    const otherStart = await post(mainLab.baseUrl, '/api/secure/start', {
      usn: 'LAB002',
      accessCode: 'lab-pass-002',
    });
    const idor = await request(
      mainLab.baseUrl,
      `/api/secure/results/${secureStart.body.attemptId}`,
      { headers: { Authorization: `Bearer ${otherStart.body.token}` } },
    );
    check(
      'Result IDOR blocked',
      idor.response.status === 403,
      `LAB002 token reading LAB001 result returned ${idor.response.status}`,
    );

    const ownResult = await request(
      mainLab.baseUrl,
      `/api/secure/results/${secureStart.body.attemptId}`,
      { headers: { Authorization: `Bearer ${secureStart.body.token}` } },
    );
    check(
      'Owner can still read result',
      ownResult.response.status === 200 && ownResult.body.score === 0,
      `owner token returned ${ownResult.response.status} and score 0/10`,
    );

    const reset = await post(mainLab.baseUrl, '/api/lab/reset', {});
    const afterReset = await post(mainLab.baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    check(
      'Lab reset works',
      reset.response.status === 200 && afterReset.response.status === 201,
      'LAB001 could start again after reset',
    );
  } finally {
    await stopServer(mainLab.server);
  }

  const expiryLab = await startServer({ durationMs: 20 });
  try {
    const expiringStart = await post(expiryLab.baseUrl, '/api/secure/start', {
      usn: 'LAB001',
      accessCode: 'lab-pass-001',
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    const lateSubmit = await post(
      expiryLab.baseUrl,
      '/api/secure/submit',
      {
        attemptId: expiringStart.body.attemptId,
        answers: correctAnswers,
      },
      { Authorization: `Bearer ${expiringStart.body.token}` },
    );
    check(
      'Timer bypass blocked',
      lateSubmit.response.status === 410,
      `late secure submission returned ${lateSubmit.response.status}`,
    );
  } finally {
    await stopServer(expiryLab.server);
  }

  const passed = results.filter((result) => result.passed).length;
  console.log(`\nResult: ${passed}/${results.length} checks passed`);
  if (passed !== results.length) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`[FAIL] Red-team check crashed — ${error.message}`);
  process.exitCode = 1;
});
