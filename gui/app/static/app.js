// Keep the newest output in view, unless the reader has scrolled up.
let follow = true;
document.addEventListener("htmx:beforeSwap", () => {
  const box = document.getElementById("output");
  if (box) follow = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
});
document.addEventListener("htmx:afterSettle", () => {
  const box = document.getElementById("output");
  if (box && follow) box.scrollTop = box.scrollHeight;
});
