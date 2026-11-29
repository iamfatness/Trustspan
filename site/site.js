const reduced = matchMedia('(prefers-reduced-motion: reduce)');
let motion;
for (const item of document.querySelectorAll('details')) {
  const panel = item.querySelector('.detail');
  let animation;
  item.addEventListener('toggle', async () => {
    animation?.stop();
    if (!item.open || reduced.matches) return;
    motion ??= import('https://cdn.jsdelivr.net/npm/motion@12.23.24/+esm').catch(() => null);
    const library = await motion;
    if (library && item.open && !reduced.matches) {
      animation = library.animate(panel, { opacity: [0.7, 1], x: [4, 0] }, { duration: 0.18 });
    }
  });
}
