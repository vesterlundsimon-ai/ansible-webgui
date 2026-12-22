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

// The list behind "Security updates". Clicking works without this script. It adds
// the position, opening on hover, and keeps the list open while the page refreshes.
let hovered = null;
let closing;

function severityList(target) {
  const button = target.closest?.("button.severity");
  return button ? document.getElementById(button.getAttribute("popovertarget")) : null;
}

document.addEventListener("beforetoggle", (event) => {
  const list = event.target;
  if (event.newState !== "open" || !list.matches(".severity-list")) return;
  const box = list.previousElementSibling.getBoundingClientRect();
  const below = innerHeight - box.bottom;
  const up = below < 260 && box.top > below;
  list.style.left = `${Math.max(8, Math.min(box.left, innerWidth - 428))}px`;
  list.style.top = up ? "auto" : `${box.bottom + 4}px`;
  list.style.bottom = up ? `${innerHeight - box.top + 4}px` : "auto";
  list.style.maxHeight = `${(up ? box.top : below) - 16}px`;
}, true);

document.addEventListener("pointerover", (event) => {
  if (event.pointerType !== "mouse") return;
  const list = severityList(event.target);
  if (list || hovered?.contains(event.target)) clearTimeout(closing);
  if (!list || list.matches(":popover-open")) return;
  // Leave a list alone that was opened with a click.
  if (document.querySelector(".severity-list:popover-open") && !hovered) return;
  list.showPopover();
  hovered = list;
});

document.addEventListener("pointerout", (event) => {
  if (!hovered || !(severityList(event.target) || hovered.contains(event.target))) return;
  clearTimeout(closing);
  closing = setTimeout(() => {
    hovered?.hidePopover();
    hovered = null;
  }, 250);
});

document.addEventListener("click", (event) => {
  // A click on a button whose list is open because of hovering keeps it open.
  const list = severityList(event.target);
  if (list && list === hovered) event.preventDefault();
  if (list || hovered?.contains(event.target)) {
    clearTimeout(closing);
    hovered = null;
  }
}, true);

document.addEventListener("htmx:beforeSwap", (event) => {
  const refresh = event.detail.requestConfig.elt.id === "nodes";
  if (refresh && document.querySelector(".severity-list:popover-open")) {
    event.detail.shouldSwap = false;
  }
});
