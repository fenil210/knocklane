'use strict';

const trace = document.querySelector('.trace');
const controls = trace.querySelector('.progress');
const buttons = [...controls.querySelectorAll('button')];
const title = trace.querySelector('#trace-title');
const description = trace.querySelector('#trace-copy');
const steps = [
  ['Waiting for the owner', 'The peer’s request is held. Dot can’t see it yet.'],
  ['One request gets through', 'The owner approves this request. The next request still needs approval.'],
  ['The reply goes back to the sender', 'With the owner’s permission, Dot replies to the original request.'],
];

for (const button of buttons) {
  button.addEventListener('click', () => {
    const index = Number(button.dataset.step);
    const [heading, copy] = steps[index];
    trace.dataset.stage = String(index);
    for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
    title.textContent = heading;
    description.textContent = copy;
  });
}
controls.hidden = false;
