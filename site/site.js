const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const animations = new Map();
let motion;

for (const item of document.querySelectorAll('.profile-rows details')) {
  const panel = item.querySelector('.detail');
  let generation = 0;

  item.addEventListener('toggle', async () => {
    const current = ++generation;
    animations.get(item)?.cancel();
    animations.delete(item);
    if (!item.open || reducedMotion.matches) return;

    motion ??= import('https://cdn.jsdelivr.net/npm/motion@12.23.24/+esm').catch(() => null);
    const library = await motion;
    if (library && generation === current && item.open && !reducedMotion.matches) {
      animations.set(item, library.animate(panel, { opacity: [0.72, 1] }, { duration: 0.18 }));
    }
  });
}

reducedMotion.addEventListener('change', () => {
  for (const animation of animations.values()) animation.cancel();
  animations.clear();
});
