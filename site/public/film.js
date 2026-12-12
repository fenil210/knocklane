const chooser = document.querySelector('.film-switch');
const scenes = new Map(Array.from(document.querySelectorAll('[data-example]'),
  (scene) => [scene.dataset.example, scene]));
const choices = Array.from(chooser.querySelectorAll('button[data-scene]'));

chooser.addEventListener('click', (event) => {
  const button = event.target.closest('button[data-scene]');
  if (!button || button.getAttribute('aria-pressed') === 'true') return;

  for (const choice of choices) {
    const selected = choice === button;
    choice.setAttribute('aria-pressed', String(selected));
    scenes.get(choice.dataset.scene).hidden = !selected;
  }
});
chooser.hidden = false;
