(() => {
  const root = document.documentElement;
  const saved = localStorage.getItem('soc-theme');
  root.dataset.theme = saved || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.getElementById('themeToggle')?.addEventListener('click', () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('soc-theme', root.dataset.theme);
  });
  document.getElementById('menuToggle')?.addEventListener('click', () => document.getElementById('sidebar')?.classList.toggle('open'));
  document.querySelectorAll('[data-filter-target]').forEach(input => input.addEventListener('input', () => {
    const query = input.value.toLowerCase();
    document.getElementById(input.dataset.filterTarget)?.querySelectorAll('[data-filter-text]').forEach(row => row.hidden = !row.dataset.filterText.toLowerCase().includes(query));
  }));
  document.querySelectorAll('.tab[data-tab]').forEach(tab => tab.addEventListener('click', () => {
    document.querySelectorAll('.tab[data-tab],.tab-panel').forEach(item => item.classList.remove('active'));
    tab.classList.add('active');
    document.querySelector(`[data-panel="${tab.dataset.tab}"]`)?.classList.add('active');
  }));
})();

window.socChart = (id, labels, values, label, color = '#d79b54', doughnut = false) => {
  const canvas = document.getElementById(id);
  if (!canvas || typeof Chart === 'undefined') return;
  new Chart(canvas, {type: doughnut ? 'doughnut' : 'bar', data: {labels, datasets: [{label, data: values, backgroundColor: doughnut ? ['#d79b54','#3d876f','#6471a8','#b84b55','#8e6daa','#57a2a2'] : color, borderRadius: 5}]}, options: {responsive:true, maintainAspectRatio:false, plugins:{legend:{display:doughnut}}, scales:doughnut?{}:{x:{ticks:{display:labels.length<18}},y:{beginAtZero:true}}}});
};
