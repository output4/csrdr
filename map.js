// Вкладка «Карта»: разбор демо и текущий матч (без позиций игроков).
(() => {
  const $ = id => document.getElementById(id);
  const SIZE = 1024;  // координаты схемы, к ним привязан scale из файлов игры
  const T = 2, CT = 3;
  const COLOR = { [T]: '#f0b43c', [CT]: '#5aa9ff' };
  const SIDE = { [T]: 'T', [CT]: 'CT' };
  const GRENADE = { smoke: [144, '#c9ced6'], fire: [140, '#ff7a3c'], flash: [120, '#ffffff'], he: [200, '#ff5050'] };
  const HEAT_CELL = 8, HEAT_SKIP = 5;  // пропускаем первые секунды: все стоят на базе

  let live = { connected: false, match: null, replays: [], maps: [] };
  let source = null;       // 'live' или id демо; null - ещё не выбран
  let map = null;          // { name, pos_x, pos_y, scale, layers: [{ name, min, max, image }], box }
  let mapError = '';
  let wantedMap = null, loadingMap = null;
  let replay = null, loadingReplay = null;
  let round = 0, time = 0, playing = false;
  let heatCache = { key: '', canvas: null };
  let online = false, lastFrame = 0;

  const text = (tag, value, className = '') => {
    const element = document.createElement(tag);
    element.textContent = value;
    element.className = className;
    return element;
  };
  const visible = () => !$('map').hidden;

  async function getJson(path) {
    const response = await fetch(location.origin + path);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  }

  // --- Связь с сервером ---

  function connect() {
    const socket = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`);
    socket.onmessage = event => { online = true; receive(JSON.parse(event.data)); };
    socket.onclose = async () => {
      // Некоторые браузеры не передают пароль в WebSocket, тогда опрашиваем обычным запросом.
      try {
        const data = await getJson('/api/live');
        online = true;
        receive(data);
      } catch {
        online = false;
        renderInfo();
      }
      setTimeout(connect, 2000);
    };
  }

  function receive(data) {
    const changed = JSON.stringify(live.replays) !== JSON.stringify(data.replays);
    live = data;
    if (source === null) source = !live.match && live.replays.length ? live.replays[0].id : 'live';
    if (changed || !$('source').options.length) renderSources();
    if (source === 'live') loadMap(live.match?.map ?? null);
    else if (!replay) loadReplay(source);
    else if (!map) loadMap(replay.map);
    renderInfo();
    if (source === 'live') renderSides();
    draw();
  }

  async function loadMap(name) {
    if (name === wantedMap && (map || loadingMap === name)) return;
    wantedMap = name;
    map = null;
    mapError = '';
    renderLayers();
    if (!name) return;
    if (!live.maps.includes(name)) { mapError = missing(name); return; }
    loadingMap = name;
    try {
      const data = await getJson('/api/map?name=' + encodeURIComponent(name));
      const layers = await Promise.all(data.layers.map(async layer => {
        const image = new Image();
        image.src = 'data:image/png;base64,' + layer.png;
        await image.decode();
        return { ...layer, png: null, image };
      }));
      if (wantedMap !== name) return;  // пока грузили, карта сменилась
      map = { ...data, layers, box: contentBox(layers) };
    } catch (error) {
      if (wantedMap !== name) return;
      wantedMap = null;
      mapError = `Не удалось загрузить карту: ${error.message}`;
    } finally {
      if (loadingMap === name) loadingMap = null;
    }
    renderLayers();
    renderInfo();
    draw();
  }

  const missing = name => `Схемы ${name} на сервере нет. Запустите на ПК с игрой: python mapdata.py`;

  // Прозрачные поля схемы отрезаются, чтобы карта заняла весь экран.
  function contentBox(layers) {
    const n = 256, canvas = new OffscreenCanvas(n, n), c = canvas.getContext('2d');
    for (const layer of layers) c.drawImage(layer.image, 0, 0, n, n);
    const pixels = c.getImageData(0, 0, n, n).data;
    let left = n, top = n, right = 0, bottom = 0;
    const edge = 2;  // у некоторых схем по самому краю нарисована рамка
    for (let y = edge; y < n - edge; y++) for (let x = edge; x < n - edge; x++) {
      if (pixels[(y * n + x) * 4 + 3] < 20) continue;
      left = Math.min(left, x); right = Math.max(right, x + 1);
      top = Math.min(top, y); bottom = Math.max(bottom, y + 1);
    }
    if (right <= left) return { x: 0, y: 0, w: SIZE, h: SIZE };
    const k = SIZE / n, pad = 12;
    return { x: left * k - pad, y: top * k - pad, w: (right - left) * k + 2 * pad, h: (bottom - top) * k + 2 * pad };
  }

  async function loadReplay(id) {
    if (loadingReplay === id) return;
    loadingReplay = id;
    replay = null;
    setPlaying(false);
    renderInfo('Загружаю демо…');
    try {
      const data = await getJson('/api/replay?name=' + encodeURIComponent(id));
      if (source !== id) return;
      replay = data;
      selectRound(0);
      renderRounds();
      await loadMap(replay.map);
      renderInfo();
    } catch (error) {
      if (source === id) renderInfo(`Не удалось загрузить демо: ${error.message}`);
    } finally {
      if (loadingReplay === id) loadingReplay = null;
    }
    renderControls();
    draw();
  }

  // --- Панели ---

  function renderSources() {
    const options = [new Option('Текущий матч', 'live')];
    for (const r of live.replays) options.push(new Option(`${r.map} ${r.score.join(':')}, ${r.played}`, r.id));
    $('source').replaceChildren(...options);
    $('source').value = source;
  }

  function renderInfo(message) {
    const info = $('mapInfo');
    info.className = online ? '' : 'error';
    if (!online) info.textContent = 'Нет связи с сервером';
    else if (message) info.textContent = message;
    else if (source === 'live') info.textContent = live.match ? live.match.map : live.connected ? 'Вы в меню игры' : 'CS2 не передаёт данные';
    else info.textContent = replay ? replay.map : '';
    renderControls();
  }

  function renderControls() {
    const show = source !== 'live' && !!replay;
    $('playbar').hidden = !show;
    $('heat').hidden = !show;
  }

  function renderLayers() {
    const names = { default: 'Верхний уровень', lower: 'Нижний уровень' };
    const layers = map?.layers ?? [];
    $('layer').replaceChildren(...layers.map((layer, i) => new Option(names[layer.name] ?? layer.name, i)));
    $('layer').hidden = layers.length < 2;
  }

  function renderRounds() {
    $('round').replaceChildren(...replay.rounds.map((r, i) => new Option(`Раунд ${r.number} (CT ${r.ct}:${r.t} T)`, i)));
    $('round').value = round;
  }

  // Списки игроков и убийств строятся один раз за раунд, дальше меняются только значения.
  let rows = [], kills = [];
  function renderSides() {
    rows = []; kills = [];
    if (source === 'live') return renderMatch();
    if (!replay) { $('teams').replaceChildren(); $('feed').replaceChildren(); return; }
    const r = replay.rounds[round];
    $('teams').replaceChildren(...[CT, T].map(side => {
      const box = text('div', '', 'team');
      const heading = text('h2', `${SIDE[side]} ${side === CT ? r.ct : r.t}`);
      heading.style.color = COLOR[side];
      box.append(heading);
      r.players.forEach((p, i) => {
        if (p?.side !== side) return;
        const row = text('div', '', 'player'), name = text('span', replay.players[i]), hp = text('span', '', 'hp'), bar = text('i', '');
        bar.style.background = COLOR[side];
        row.append(name, hp, bar);
        box.append(row);
        rows.push({ p, row, hp, bar, value: null });
      });
      return box;
    }));
    const list = text('div', '');
    list.append(text('h2', 'Убийства'));
    for (const k of r.kills) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'kill';
      const name = index => {
        const element = text('b', index == null ? '-' : replay.players[index]);
        element.style.color = COLOR[r.players[index]?.side] ?? '';
        return element;
      };
      row.append(name(k.by), text('span', ` ${k.weapon}${k.headshot ? ' (в голову)' : ''} `, 'dim'), name(k.who));
      row.title = 'Перейти к моменту';
      row.onclick = () => seek(k.at - 3);
      list.append(row);
      kills.push({ at: k.at, row });
    }
    $('feed').replaceChildren(list);
    $('marks').replaceChildren(...[...r.kills.map(k => [k.at, COLOR[r.players[k.who]?.side === T ? CT : T]]), ...r.bomb.map(b => [b.at, '#ff5050'])].map(([at, color]) => {
      const mark = document.createElement('i');
      mark.style.left = `${at / r.length * 100}%`;
      mark.style.background = color;
      return mark;
    }));
  }

  function renderMatch() {
    const m = live.match, box = text('div', '');
    const line = (label, value) => {
      if (value == null || value === '') return;
      const row = text('div', '', 'fact');
      row.append(text('span', label, 'dim'), text('span', value));
      box.append(row);
    };
    if (m) {
      const phases = { warmup: 'разминка', live: 'идёт', intermission: 'перерыв', gameover: 'окончен', freezetime: 'закупка', over: 'завершён' };
      const bombs = { planted: 'установлена', exploded: 'взорвалась', defused: 'обезврежена' };
      box.append(text('h2', 'Матч'));
      line('Счёт', `CT ${m.ct ?? 0} : ${m.t ?? 0} T`);
      line('Режим', m.mode);
      line('Матч', phases[m.phase] ?? m.phase);
      line('Раунд', m.round == null ? null : m.phase === 'live' ? m.round + 1 : m.round);
      line('Фаза раунда', phases[m.round_phase] ?? m.round_phase);
      line('Бомба', bombs[m.bomb] ?? m.bomb);
      if (m.player) {
        box.append(text('h2', `Вы: ${m.player.name ?? ''} ${m.player.team ?? ''}`));
        line('Здоровье', m.player.health);
        line('Броня', m.player.armor);
        line('Деньги', m.player.money == null ? null : `$${m.player.money}`);
        line('У / П / С', `${m.player.kills ?? 0} / ${m.player.assists ?? 0} / ${m.player.deaths ?? 0}`);
      }
    }
    $('teams').replaceChildren(box);
    $('feed').replaceChildren(text('p', 'Позиции игроков показываются только при разборе демо, после матча.', 'dim'));
  }

  // --- Воспроизведение ---

  function setPlaying(value) {
    playing = value;
    $('play').textContent = playing ? 'Пауза' : 'Играть';
    lastFrame = performance.now();
    if (playing) requestAnimationFrame(tick);
  }

  function tick(now) {
    if (!playing || !replay || !visible()) return;
    time += Math.min((now - lastFrame) / 1000, 0.25) * Number($('speed').value);
    lastFrame = now;
    if (time >= replay.rounds[round].length) {
      if (round + 1 < replay.rounds.length) selectRound(round + 1);
      else { time = replay.rounds[round].length; setPlaying(false); }
    }
    draw();
    if (playing) requestAnimationFrame(tick);
  }

  function selectRound(index) {
    round = index;
    time = 0;
    $('round').value = index;
    $('time').max = replay.rounds[index].length;
    renderSides();
    draw();
  }

  function seek(seconds) {
    if (!replay) return;
    time = Math.max(0, Math.min(seconds, replay.rounds[round].length));
    draw();
  }

  function positionAt(p) {
    const f = time * replay.rate, i = Math.min(Math.floor(f), p.hp.length - 1), j = Math.min(i + 1, p.hp.length - 1);
    let k = f - i;
    if (k > 1 || Math.hypot(p.x[j] - p.x[i], p.y[j] - p.y[i]) > 200) k = 0;  // телепорт не сглаживаем
    const turn = ((p.yaw[j] - p.yaw[i] + 540) % 360) - 180;
    return {
      x: p.x[i] + (p.x[j] - p.x[i]) * k, y: p.y[i] + (p.y[j] - p.y[i]) * k,
      z: p.z[i], yaw: p.yaw[i] + turn * k, hp: p.hp[i],
    };
  }

  // --- Рисование ---

  const onLayer = z => {
    const layer = map.layers[Number($('layer').value) || 0];
    return map.layers.length < 2 || (z >= layer.min && z < layer.max);
  };

  function draw() {
    if (!visible()) return;
    const canvas = $('mapCanvas'), ratio = devicePixelRatio || 1;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) {
      canvas.width = Math.round(w * ratio);
      canvas.height = Math.round(h * ratio);
    }
    const c = canvas.getContext('2d');
    c.setTransform(ratio, 0, 0, ratio, 0, 0);
    c.clearRect(0, 0, w, h);
    if (!map) return drawMessage(c, w, h);

    const { box } = map, scale = Math.min(w / box.w, h / box.h);
    const ox = (w - box.w * scale) / 2 - box.x * scale, oy = (h - box.h * scale) / 2 - box.y * scale;
    const px = x => ox + (x - map.pos_x) / map.scale * scale;
    const py = y => oy + (map.pos_y - y) / map.scale * scale;
    const layer = map.layers[Number($('layer').value) || 0];
    c.imageSmoothingQuality = 'high';
    c.drawImage(layer.image, ox, oy, SIZE * scale, SIZE * scale);
    if (source === 'live' || !replay || replay.map !== map.name) return;

    const heat = heatmap();
    if (heat) c.drawImage(heat, ox, oy, SIZE * scale, SIZE * scale);
    const r = replay.rounds[round];
    const size = Math.max(6, Math.min(11, scale * 8));

    for (const g of r.grenades) {
      if (time < g.at || time > g.at + g.for) continue;
      const [radius, color] = GRENADE[g.kind];
      c.globalAlpha = onLayer(g.z) ? 0.5 : 0.12;
      c.fillStyle = color;
      c.beginPath(); c.arc(px(g.x), py(g.y), radius / map.scale * scale, 0, 7); c.fill();
    }
    c.globalAlpha = 1;
    drawBomb(c, r, px, py, size);

    c.font = '12px Segoe UI, sans-serif';
    c.textAlign = 'center';
    c.textBaseline = 'bottom';
    c.lineWidth = 2;
    const states = r.players.map(p => p && { side: p.side, ...positionAt(p) });
    states.forEach(s => {  // убитые под живыми
      if (!s || s.hp > 0) return;
      const x = px(s.x), y = py(s.y), d = size * 0.6;
      c.globalAlpha = onLayer(s.z) ? 0.6 : 0.2;
      c.strokeStyle = COLOR[s.side];
      c.beginPath(); c.moveTo(x - d, y - d); c.lineTo(x + d, y + d); c.moveTo(x + d, y - d); c.lineTo(x - d, y + d); c.stroke();
    });
    states.forEach((s, i) => {
      if (!s || s.hp <= 0) return;
      const x = px(s.x), y = py(s.y), angle = -s.yaw * Math.PI / 180;
      c.globalAlpha = onLayer(s.z) ? 1 : 0.35;
      c.fillStyle = COLOR[s.side];
      c.beginPath();
      c.moveTo(x + Math.cos(angle) * size * 1.9, y + Math.sin(angle) * size * 1.9);
      c.arc(x, y, size, angle + 0.6, angle - 0.6 + 2 * Math.PI);
      c.closePath(); c.fill();
      c.strokeStyle = '#14161a'; c.stroke();
      c.lineWidth = 3;
      c.strokeText(replay.players[i], x, y - size - 4);
      c.lineWidth = 2;
      c.fillStyle = '#fff';
      c.fillText(replay.players[i], x, y - size - 4);
    });
    c.globalAlpha = 1;
    updatePanels(r);
  }

  function drawBomb(c, r, px, py, size) {
    const planted = r.bomb.find(b => b.kind === 'planted');
    if (!planted || time < planted.at) return;
    const end = r.bomb.find(b => b.kind !== 'planted' && time >= b.at);
    const x = px(planted.x), y = py(planted.y);
    c.fillStyle = end?.kind === 'defused' ? '#5fd38d' : '#ff5050';
    if (end?.kind === 'exploded') {
      c.globalAlpha = 0.25;
      c.beginPath(); c.arc(x, y, size * 6, 0, 7); c.fill();
      c.globalAlpha = 1;
    }
    c.fillRect(x - size * 0.7, y - size * 0.7, size * 1.4, size * 1.4);
  }

  function drawMessage(c, w, h) {
    let message = mapError;
    if (!message && source === 'live' && !live.match) {
      message = live.connected ? 'Зайдите в матч, и здесь появится карта'
        : 'Чтобы видеть текущую карту, запустите на ПК с игрой: python gsi.py\nЧтобы разобрать матч: python demo.py match.dem';
    }
    c.fillStyle = '#969ca8';
    c.font = '15px Segoe UI, sans-serif';
    c.textAlign = 'center';
    c.textBaseline = 'middle';
    message.split('\n').forEach((line, i) => c.fillText(line, w / 2, h / 2 + i * 26));
  }

  function updatePanels(r) {
    $('time').value = time;
    $('clock').textContent = `${clock(time)} / ${clock(r.length)}`;
    for (const item of rows) {
      const hp = item.p.hp[Math.min(Math.floor(time * replay.rate), item.p.hp.length - 1)];
      if (hp === item.value) continue;
      item.value = hp;
      item.hp.textContent = hp > 0 ? hp : 'убит';
      item.bar.style.width = `${Math.min(hp, 100)}%`;
      item.row.classList.toggle('dead', hp <= 0);
    }
    for (const k of kills) k.row.classList.toggle('future', k.at > time);
  }

  const clock = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

  function heatmap() {
    const mode = $('heat').value;
    if (mode === 'off') return null;
    const key = [source, mode, $('layer').value].join();
    if (heatCache.key === key) return heatCache.canvas;
    const n = SIZE / HEAT_CELL, cells = new Float32Array(n * n);
    for (const r of replay.rounds) for (const p of r.players) {
      if (!p || (mode !== 'all' && p.side !== Number(mode))) continue;
      for (let i = Math.floor(HEAT_SKIP * replay.rate); i < p.hp.length; i += 2) {
        if (p.hp[i] <= 0) break;
        if (!onLayer(p.z[i])) continue;
        const x = Math.floor((p.x[i] - map.pos_x) / map.scale / HEAT_CELL), y = Math.floor((map.pos_y - p.y[i]) / map.scale / HEAT_CELL);
        if (x >= 0 && y >= 0 && x < n && y < n) cells[y * n + x]++;
      }
    }
    // Верхние 2% ячеек считаются максимумом, иначе одна точка засветит всю шкалу.
    const used = cells.filter(v => v > 0).sort(), top = used[Math.floor(used.length * 0.98)] || 1;
    const canvas = new OffscreenCanvas(n, n), c = canvas.getContext('2d'), image = c.createImageData(n, n);
    cells.forEach((v, i) => {
      const k = Math.sqrt(Math.min(v / top, 1));
      image.data.set([255, 210 - 170 * k, 40, v ? 50 + 190 * k : 0], i * 4);
    });
    c.putImageData(image, 0, 0);
    heatCache = { key, canvas };
    return canvas;
  }

  // --- Управление ---

  $('source').onchange = event => {
    source = event.target.value;
    replay = null;
    setPlaying(false);
    if (source === 'live') loadMap(live.match?.map ?? null);
    else loadReplay(source);
    renderSides();
    renderInfo();
    draw();
  };
  $('layer').onchange = $('heat').onchange = draw;
  $('play').onclick = () => {
    if (!playing && time >= replay.rounds[round].length) time = 0;
    setPlaying(!playing);
  };
  $('round').onchange = event => selectRound(Number(event.target.value));
  $('time').oninput = event => seek(Number(event.target.value));
  $('full').onclick = () => document.fullscreenElement ? document.exitFullscreen() : $('map').requestFullscreen();
  addEventListener('resize', draw);
  addEventListener('keydown', event => {
    if (!visible() || !replay || event.target.closest('select, input, button')) return;
    if (event.code === 'Space') { event.preventDefault(); $('play').click(); }
    else if (event.code === 'ArrowLeft') seek(time - 5);
    else if (event.code === 'ArrowRight') seek(time + 5);
  });

  function showTab() {
    const isMap = location.hash === '#map';
    $('map').hidden = !isMap;
    $('traffic').hidden = isMap;
    $('trafficHeader').hidden = isMap;
    document.body.classList.toggle('map', isMap);
    $('tabMap').setAttribute('aria-current', isMap ? 'page' : 'false');
    $('tabTraffic').setAttribute('aria-current', isMap ? 'false' : 'page');
    if (isMap) { draw(); if (playing) setPlaying(true); }
  }
  addEventListener('hashchange', showTab);
  showTab();
  connect();
})();
