const themeButton = document.getElementById("themeToggle");
if (themeButton) themeButton.onclick = () => {
  const r = document.documentElement, n = r.dataset.theme == "dark" ? "light" : "dark";
  r.dataset.theme = n; try { localStorage.theme = n } catch (e) {}
};
const seen = new IntersectionObserver(list => list.forEach(x => x.isIntersecting && x.target.classList.add("show")), {threshold: .1});
document.querySelectorAll(".workflow-card, main > .card, .section-heading").forEach(el => { el.classList.add("reveal"); seen.observe(el) });

const side = document.getElementById("sideToggle");
if (side) side.onclick = () => {
  const mini = document.documentElement.classList.toggle("mini");
  try { localStorage.mini = mini ? "1" : "0" } catch (e) {}
};
