// One column per interval, split by request outcome.
import { h, svg, fill, icon, formatClock, formatNumber } from './dom.js';

const height = 200;
const margin = { top: 8, right: 4, bottom: 24, left: 44 };
const plotHeight = height - margin.top - margin.bottom;

/** From the bottom of a column to its top. */
const series = [
  { key: 'ok', label: 'Answered' },
  { key: 'blocked', label: 'Blocked' },
  { key: 'failed', label: 'Failed', picture: 'error' },
  { key: 'reloading', label: 'Reload 503s', picture: 'info' },
];

export function trafficChart() {
  const picture = svg('svg', { role: 'img', tabindex: '0' });
  const tooltip = h('div', { class: 'tooltip', role: 'status', hidden: true });
  const legend = h('dl', { class: 'legend' });
  const table = h('div', { class: 'table' });
  const details = h('details', { ontoggle: drawTable }, h('summary', {}, 'Show as table'), table);
  const empty = h('figcaption', {}, 'No traffic in this period');
  const chart = h('figure', { class: 'chart' }, picture, empty, tooltip);
  let history = [];
  let selected = null;
  let seconds = 10;
  let geometry = null;

  function drawLegend(inProgress) {
    function metric(key, label, value, picture = key) {
      return h('div', { class: key }, h('dt', {}, icon(picture), label), h('dd', {}, formatNumber(value)));
    }
    fill(legend,
      series.map(({ key, label, picture }) => metric(key, label, history.reduce((sum, slice) => sum + slice[key], 0), picture)),
      metric('traffic', 'In progress now', inProgress));
  }

  function draw() {
    const width = chart.clientWidth;
    if (width === 0 || history.length === 0) {
      return;
    }

    const step = (width - margin.left - margin.right) / history.length;
    const thickness = Math.min(24, Math.max(1, step - 2));
    const top = niceTop(Math.max(...history.map(total)));
    const y = value => margin.top + plotHeight * (1 - value / top);
    geometry = { step, width };

    const lines = top % 4 === 0 ? 4 : top === 1 ? 1 : 2;
    const ticks = Array.from({ length: lines + 1 }, (_, i) => i * top / lines);
    const labelStep = (seconds === 900 ? 16 : 12) * (width < 420 ? 2 : 1);
    fill(picture,
      ticks.map(tick => [
        svg('line', { class: tick === 0 ? 'axis' : 'grid', x1: margin.left, x2: width - margin.right, y1: crisp(y(tick)), y2: crisp(y(tick)) }),
        svg('text', { x: margin.left - 8, y: y(tick) + 4, 'text-anchor': 'end' }, formatNumber(tick)),
      ]),
      history.map((slice, i) => slice.start % (seconds * labelStep) === 0 && i * step > 12 && (history.length - i) * step > 16
        && svg('text', { x: margin.left + step * i, y: height - 6, 'text-anchor': 'middle' }, formatClock(new Date(slice.start * 1000), false))),
      selected !== null && svg('rect', { class: 'band', x: margin.left + step * selected, y: margin.top, width: step, height: plotHeight }),
      history.map((slice, i) => column(slice, margin.left + step * i + (step - thickness) / 2, thickness, top)));
    picture.setAttribute('viewBox', `0 0 ${width} ${height}`);
    picture.setAttribute('aria-label', `Requests per ${seconds} seconds: ${series.map(({ key, label }) =>
      `${label.toLowerCase()} ${history.reduce((sum, slice) => sum + slice[key], 0)}`).join(', ')}. Use the arrow keys to read single values.`);
  }

  function select(index) {
    selected = index === null ? null : Math.min(history.length - 1, Math.max(0, index));
    draw();
    drawTooltip();
  }

  function drawTooltip() {
    tooltip.hidden = selected === null || geometry === null;
    if (tooltip.hidden) {
      return;
    }

    const slice = history[selected];
    fill(tooltip,
      h('div', { class: 'quiet-text' }, `${formatClock(new Date(slice.start * 1000))} to ${formatClock(new Date((slice.start + seconds) * 1000))}`),
      [...series].reverse().map(({ key, label }) => h('div', {}, h('span', { class: `key ${key}` }), h('strong', {}, formatNumber(slice[key])), h('span', { class: 'quiet-text' }, label))));
    const center = margin.left + geometry.step * (selected + 0.5);
    const right = center + 14 + tooltip.offsetWidth <= geometry.width;
    tooltip.style.left = `${right ? center + 14 : Math.max(0, center - 14 - tooltip.offsetWidth)}px`;
  }

  function drawTable() {
    if (details.open) {
      fill(table, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'From'), series.map(({ label }) => h('th', { class: 'number' }, label)))),
        h('tbody', {}, history.toReversed().map(slice => h('tr', {},
          h('td', {}, formatClock(new Date(slice.start * 1000))), series.map(({ key }) => h('td', { class: 'number' }, formatNumber(slice[key]))))))));
    }
  }

  picture.addEventListener('pointermove', event => {
    const x = event.clientX - picture.getBoundingClientRect().left - margin.left;
    select(x < 0 || geometry === null ? null : Math.floor(x / geometry.step));
  });
  picture.addEventListener('pointerleave', () => select(null));
  picture.addEventListener('blur', () => select(null));
  picture.addEventListener('keydown', event => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (move !== undefined) {
      event.preventDefault();
      select(selected === null ? history.length - 1 : selected + move);
    }
  });
  new ResizeObserver(draw).observe(chart);

  return {
    legend,
    picture: chart,
    details,
    update(newHistory, inProgress) {
      const interval = newHistory[1].start - newHistory[0].start;
      if (interval !== seconds) selected = null;
      seconds = interval;
      const moved = history.length > 0 ? (newHistory[0].start - history[0].start) / seconds : 0;
      history = newHistory;
      empty.hidden = history.some(slice => total(slice) > 0);
      if (selected !== null) {
        selected = selected - moved >= 0 && selected - moved < history.length ? selected - moved : null;
      }

      drawLegend(inProgress);
      draw();
      drawTooltip();
      drawTable();
    },
  };
}

const total = slice => slice.ok + slice.blocked + slice.failed + slice.reloading;
const crisp = position => Math.round(position) + 0.5;

/** The next round number at or above a value: 1, 2, 4, 6, 8, 10, 20, 40 and so on. Half of it is round as well. */
function niceTop(value) {
  let size = 1;
  while (size * 10 < value) {
    size *= 10;
  }

  return [1, 2, 4, 6, 8, 10].map(factor => factor * size).find(top => top >= value);
}

/** One column: its parts on top of each other with a small gap between them, and rounded at the upper end. */
function column(slice, x, width, top) {
  const parts = series.filter(({ key }) => slice[key] > 0);
  let bottom = margin.top + plotHeight;
  return parts.map(({ key }, i) => {
    // Even one failed request among thousands must be visible, so no part is lower than 2 pixels.
    const full = Math.max(2, plotHeight * slice[key] / top);
    const gap = i > 0 && full > 3 ? 2 : 0;
    const radius = i === parts.length - 1 ? Math.min(4, width / 2, full - gap) : 0;
    const up = bottom - full;
    const shape = `M${x} ${bottom - gap}V${up + radius}Q${x} ${up} ${x + radius} ${up}H${x + width - radius}Q${x + width} ${up} ${x + width} ${up + radius}V${bottom - gap}Z`;
    bottom = up;
    return svg('path', { class: key, d: shape });
  });
}
