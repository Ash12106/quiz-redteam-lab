# Local Quiz Red-Team Lab

A local-only quiz app with two tracks:

- **Vulnerable** trusts the browser. It has no sign-in, leaks correct answers,
  uses predictable attempt IDs, accepts a client-supplied score, allows repeat
  submissions, and exposes results to anyone who guesses an ID.
- **Hardened** requires a demo access code, keeps answers on the server, binds
  each attempt to a signed token, enforces expiry on the server, calculates
  the score itself, and allows one submission.

The questions, students, and accounts are fictional. The server binds to
`127.0.0.1`, so other devices on your network cannot reach it. Do not deploy
the vulnerable track, and do not use these techniques against a real quiz
unless you own it or have written permission with a defined scope.

## Safety and ethics

> **Local security education only.** This lab exists so you can practise
> attack and defence against a system you run yourself, on your own machine.
> Never point these techniques at a live college quiz, an employer's system,
> or any third-party service without written permission and a defined scope.
> Probing a system you do not own can get you disciplined or prosecuted, even
> if you only meant to look.

The design keeps that boundary mechanical, not just written:

- The server binds `127.0.0.1` explicitly. It is not reachable from your LAN
  or the internet, and a test guards that binding against regression.
- Every account, question, and result is fictional and lives in memory only.
  Restarting the server wipes it.
- There is no database, no outbound network call, and no dependency to
  install. The whole lab is Node's standard library.

## The problem it teaches

Quiz and exam apps fail in a small set of repeatable ways: they trust the
browser with the answer key, the score, the timer, or the student's identity,
and they expose results behind guessable IDs. Reading about that list is
easy to nod along to. This lab puts the broken version and the fixed version
side by side, same questions, same UI, so you can run each attack yourself
and watch exactly which server-side control stops it.

## Architecture

One Node.js process, no framework, no dependencies:

```text
Browser (public/) ── HTTP on 127.0.0.1 ──> server.js
                                             ├─ /api/vuln/*    broken track
                                             ├─ /api/secure/*  hardened track
                                             └─ in-memory Maps (attempts, failures)
```

- `server.js` holds both tracks, the question bank, HMAC-signed attempt
  tokens (SHA-256, timing-safe comparison), security headers (CSP, nosniff,
  frame denial), a 64 KB JSON body cap, and sign-in rate limiting.
- `public/` is plain HTML, CSS, and JavaScript. It renders whichever track
  you pick and talks to the matching API.
- `scripts/redteam-check.js` boots an ephemeral loopback server and runs all
  six attacks against both tracks, printing pass/fail evidence.
- `test/` covers the API behaviour with Node's built-in test runner,
  including a guard that the entry point stays loopback-only.

State is in-memory `Map`s by design. A teaching lab should reset cleanly,
and a restart or the **Reset lab** button does exactly that.

## Run it

You need Node.js 18 or newer. There are no packages to install.

```bash
cd quiz-redteam-lab
npm start
```

Open <http://127.0.0.1:3000>.

Run the automated checks in another terminal:

```bash
npm test
npm run redteam
```

`npm test` runs the unit and API tests. `npm run redteam` boots an ephemeral
loopback server and performs the attacks end to end, printing the evidence
for each mission and each hardened control.

## Demo accounts

Hardened track only:

| USN | Access code |
| --- | --- |
| `LAB001` | `lab-pass-001` |
| `LAB002` | `lab-pass-002` |

These credentials are public inside the lab so you can start immediately.
They are not a model for a real system. A production quiz should use the
institution identity provider or hashed credentials, secure cookies or an
equivalent session design, and proper account recovery controls.

Use **Reset lab** in the page, or `POST /api/lab/reset`, to clear in-memory
attempts and practise again. That reset endpoint is itself a local training
control. Never expose anything like it in production.

## Missions

Try these in order. Complete each one on Vulnerable first, reset, then repeat
it on Hardened.

1. Start an attempt as somebody else.
2. Find the correct answers before submitting.
3. Make the server record a score you did not earn.
4. Submit twice and change the recorded result.
5. Read another attempt by guessing its ID.
6. Beat the timer without answering faster.

Use the browser Network tab first. The interesting requests are the start and
submit calls. Compare the JSON each track sends and receives.

## Walkthrough

Stop here if you want to solve the missions yourself.

The examples below use macOS or Linux. On Windows PowerShell, replace `curl`
with `curl.exe` so PowerShell does not use its own alias.

### 1. Impersonation and answer leakage

Start a vulnerable attempt with any identity:

```bash
curl -s http://127.0.0.1:3000/api/vuln/start \
  -H 'Content-Type: application/json' \
  -d '{"usn":"SOMEBODY-ELSE","name":"Not The Real Student"}'
```

Look at the response. Two flaws are visible immediately:

- The server accepted the identity without proof.
- Every question includes `correctIndex`.

The attempt ID is also predictable. The first one after a reset is `1001`,
then `1002`, and so on.

Try the hardened equivalent:

```bash
curl -s http://127.0.0.1:3000/api/secure/start \
  -H 'Content-Type: application/json' \
  -d '{"usn":"LAB001","accessCode":"wrong-code"}'
```

Expected result: `401 Invalid USN or access code`.

Start correctly and inspect the questions:

```bash
curl -s http://127.0.0.1:3000/api/secure/start \
  -H 'Content-Type: application/json' \
  -d '{"usn":"LAB001","accessCode":"lab-pass-001"}'
```

The response contains a random attempt ID, a signed token, and questions
without `correctIndex`.

### 2. Score tampering, timer bypass, and replay

Submit deliberately wrong answers to the vulnerable attempt, but add fields
the normal page never sends:

```bash
curl -s http://127.0.0.1:3000/api/vuln/submit \
  -H 'Content-Type: application/json' \
  -d '{
    "attemptId": 1001,
    "answers": [0,0,0,0,0,0,0,0,0,0],
    "score": 999,
    "elapsedSeconds": 99999
  }'
```

The server records score `999` and accepts the impossible elapsed time. It
never checks when the attempt started.

Submit again with a different score:

```bash
curl -s http://127.0.0.1:3000/api/vuln/submit \
  -H 'Content-Type: application/json' \
  -d '{
    "attemptId": 1001,
    "answers": [0,0,0,0,0,0,0,0,0,0],
    "score": 12345,
    "elapsedSeconds": 1
  }'
```

The second submission overwrites the first. There is no submitted-state check.

For the hardened track, copy the `attemptId` and `token` from the secure
start response:

```bash
curl -s http://127.0.0.1:3000/api/secure/submit \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer PASTE_TOKEN_HERE' \
  -d '{
    "attemptId": "PASTE_ATTEMPT_ID_HERE",
    "answers": [0,0,0,0,0,0,0,0,0,0],
    "score": 999,
    "elapsedSeconds": 99999
  }'
```

The extra fields are ignored. The server calculates the real score from the
answers it holds. Send the same request again and it returns `409` because
the attempt is already submitted. Wait until after the ten-minute deadline
before the first submission and it returns `410` because expiry is checked
against server time.

### 3. Reading another result

The vulnerable result needs no token:

```bash
curl -s http://127.0.0.1:3000/api/vuln/results/1001
```

Anyone can change `1001` to another predictable ID and read that student's
name, USN, answers, and score. This is broken access control, often called
IDOR or BOLA when the object ID is the thing being manipulated.

The hardened result requires the token issued for that exact attempt:

```bash
curl -s http://127.0.0.1:3000/api/secure/results/PASTE_ATTEMPT_ID_HERE \
  -H 'Authorization: Bearer PASTE_TOKEN_HERE'
```

Remove the header and the server returns `401`. Use LAB002's token against
LAB001's attempt and it returns `403`. Authentication alone is not enough;
the server also checks that the authenticated attempt owns the object.

## What fixed each flaw

| Vulnerable behaviour | Hardened control |
| --- | --- |
| Any USN and name accepted | Access code checked before an attempt is created |
| Correct answers sent to browser | Answer key stays in server memory |
| Sequential attempt IDs | Random UUIDs |
| Client can send `score` | Server calculates score from stored answers |
| Client can send elapsed time | Server stores start and expiry times |
| Repeat submissions overwrite | Submitted state checked; second submit gets `409` |
| Result readable by ID alone | Signed token plus ownership check |
| Unlimited new attempts | One secure attempt per demo account until lab reset |
| Repeated bad access codes | Failed sign-ins are rate-limited |

Random IDs help, but they are not the access control. The ownership check is
the control. Likewise, hiding answers in the page would not be enough if the
API still returned them. The secure API removes them from the response.

## Files

```text
quiz-redteam-lab/
├── package.json
├── server.js
├── public/
│   ├── index.html
│   ├── app.js
│   └── styles.css
├── scripts/
│   └── redteam-check.js
├── test/
│   ├── lab.test.js
│   └── loopback.test.js
└── .github/workflows/ci.yml
```

Data is kept in memory only. Restarting the server or resetting the lab
clears every attempt.

## Limitations

Honest boundaries, so nobody mistakes this for a production quiz:

- Demo access codes are printed in the README and UI on purpose. A real
  system needs an identity provider or hashed credentials, secure session
  cookies, and account recovery controls.
- State is in-memory and single-process. Nothing persists, and it will not
  scale past one machine. That is fine for a lab and wrong for an exam hall.
- The hardened track is a teaching model of the controls, not a certified
  secure product. It has not had an independent security audit.
- Six missions cover the classic quiz flaws. They do not cover XSS, CSRF,
  SQL injection, or proctoring bypasses.

## Roadmap

Future work, not built yet:

- More missions, starting with stored XSS in a name field and CSRF on submit.
- A question-bank file so instructors can swap in their own fictional sets.
- A printable worksheet version of the missions for classroom use.

## License

MIT. See [LICENSE](LICENSE).
