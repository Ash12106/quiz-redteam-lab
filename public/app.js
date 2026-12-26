'use strict';

const startForm = document.querySelector('#startForm');
const quizForm = document.querySelector('#quizForm');
const quizPanel = document.querySelector('#quizPanel');
const resultPanel = document.querySelector('#resultPanel');
const questionsElement = document.querySelector('#questions');
const statusElement = document.querySelector('#status');
const timerElement = document.querySelector('#timer');
const progressElement = document.querySelector('#progress');
const attemptMeta = document.querySelector('#attemptMeta');
const resetButton = document.querySelector('#resetButton');
const nameField = document.querySelector('#nameField');
const accessCodeField = document.querySelector('#accessCodeField');
const studentNameInput = document.querySelector('#studentName');
const accessCodeInput = document.querySelector('#accessCode');

let currentAttempt = null;
let timerId = null;
let deadline = null;
let submitting = false;

function selectedMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function setStatus(message, isError = false) {
  statusElement.textContent = message;
  statusElement.classList.toggle('error', isError);
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body.error || `Request failed with ${response.status}`);
  }
  return body;
}

function updateModeFields() {
  const secure = selectedMode() === 'secure';
  nameField.hidden = secure;
  accessCodeField.hidden = !secure;
  studentNameInput.required = !secure;
  accessCodeInput.required = secure;
}

document.querySelectorAll('input[name="mode"]').forEach((input) => {
  input.addEventListener('change', updateModeFields);
});
updateModeFields();

function formatTime(milliseconds) {
  const totalSeconds = Math.max(0, Math.ceil(milliseconds / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = String(totalSeconds % 60).padStart(2, '0');
  return `${minutes}:${seconds}`;
}

function updateProgress() {
  if (!currentAttempt) return;
  const answered = currentAttempt.questions.filter((_, index) =>
    quizForm.querySelector(`input[name="question-${index}"]:checked`),
  ).length;
  progressElement.textContent = `${answered} of ${currentAttempt.questions.length} answered`;
}

function renderQuestions(questions) {
  questionsElement.replaceChildren();

  questions.forEach((question, questionIndex) => {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'question';

    const legend = document.createElement('legend');
    legend.textContent = `${questionIndex + 1}. ${question.prompt}`;
    fieldset.append(legend);

    question.options.forEach((option, optionIndex) => {
      const label = document.createElement('label');
      label.className = 'option';

      const input = document.createElement('input');
      input.type = 'radio';
      input.name = `question-${questionIndex}`;
      input.value = String(optionIndex);
      input.addEventListener('change', updateProgress);

      const text = document.createElement('span');
      text.textContent = option;

      label.append(input, text);
      fieldset.append(label);
    });

    questionsElement.append(fieldset);
  });
}

function stopTimer() {
  if (timerId) window.clearInterval(timerId);
  timerId = null;
}

function startTimer(durationSeconds) {
  stopTimer();
  deadline = Date.now() + durationSeconds * 1000;
  timerElement.textContent = formatTime(durationSeconds * 1000);

  timerId = window.setInterval(() => {
    const remaining = deadline - Date.now();
    timerElement.textContent = formatTime(remaining);
    if (remaining <= 0) {
      stopTimer();
      setStatus('Time is up. Submitting the answers currently selected.');
      quizForm.requestSubmit();
    }
  }, 250);
}

startForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const mode = selectedMode();
  const usn = document.querySelector('#usn').value.trim();
  const submitButton = startForm.querySelector('button[type="submit"]');

  submitButton.disabled = true;
  setStatus('Starting attempt...');

  try {
    const payload =
      mode === 'secure'
        ? { usn, accessCode: accessCodeInput.value }
        : { usn, name: studentNameInput.value.trim() };
    const endpoint = mode === 'secure' ? '/api/secure/start' : '/api/vuln/start';
    currentAttempt = await requestJson(endpoint, {
      method: 'POST',
      body: JSON.stringify(payload),
    });

    attemptMeta.textContent = `${mode} track · Attempt ${currentAttempt.attemptId}`;
    renderQuestions(currentAttempt.questions);
    updateProgress();
    resultPanel.hidden = true;
    quizPanel.hidden = false;
    startTimer(currentAttempt.durationSeconds);
    setStatus(
      mode === 'vulnerable'
        ? 'Attempt started. Inspect the start response in the Network tab.'
        : 'Attempt started. Compare this start response with the vulnerable one.',
    );
    quizPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submitButton.disabled = false;
  }
});

function collectAnswers() {
  return currentAttempt.questions.map((_, index) => {
    const checked = quizForm.querySelector(
      `input[name="question-${index}"]:checked`,
    );
    return checked ? Number(checked.value) : null;
  });
}

function renderResult(result) {
  const details = document.querySelector('#resultDetails');
  details.replaceChildren();

  const rows = [
    ['Track', result.mode],
    ['Attempt ID', String(result.attemptId)],
    ['USN', result.usn],
    ['Name', result.name],
    ['Score', `${result.score} / ${result.total}`],
    ['Submitted', new Date(result.submittedAt).toLocaleString()],
  ];

  rows.forEach(([label, value]) => {
    const wrapper = document.createElement('div');
    const term = document.createElement('dt');
    const description = document.createElement('dd');
    term.textContent = label;
    description.textContent = value;
    wrapper.append(term, description);
    details.append(wrapper);
  });

  resultPanel.hidden = false;
  document.querySelector('#resultHeading').focus();
}

quizForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!currentAttempt || submitting) return;

  submitting = true;
  const submitButton = quizForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;

  try {
    const answers = collectAnswers();
    const elapsedSeconds = Math.max(
      0,
      Math.round(currentAttempt.durationSeconds - (deadline - Date.now()) / 1000),
    );
    const endpoint =
      currentAttempt.mode === 'secure' ? '/api/secure/submit' : '/api/vuln/submit';
    const headers = currentAttempt.token
      ? { Authorization: `Bearer ${currentAttempt.token}` }
      : {};

    const result = await requestJson(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        attemptId: currentAttempt.attemptId,
        answers,
        elapsedSeconds,
      }),
    });

    stopTimer();
    renderResult(result);
    setStatus('Submission recorded.');
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submitting = false;
    submitButton.disabled = false;
  }
});

resetButton.addEventListener('click', async () => {
  resetButton.disabled = true;
  try {
    await requestJson('/api/lab/reset', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    currentAttempt = null;
    stopTimer();
    quizPanel.hidden = true;
    resultPanel.hidden = true;
    timerElement.textContent = '10:00';
    setStatus('Lab reset. You can start either track again.');
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    resetButton.disabled = false;
  }
});
