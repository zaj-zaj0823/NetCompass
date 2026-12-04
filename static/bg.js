/* 鼠标联动双主题背景 Canvas（宣纸水墨晕染 / 玄墨粒子星云）：原生高刷丝滑渲染 + 离屏预烘光晕 + 连线分桶合批 */
(function initInteractiveBg() {
  const canvas = document.getElementById("bgCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d", { alpha: true });
  if (!ctx) return;

  let w = 0, h = 0, dpr = 1;
  const mouse = { x: -9999, y: -9999, tx: -9999, ty: -9999, active: false };
  const particles = [];
  const washes = [];
  const sparks = [];
  const rings = [];
  const dotBuckets = [[], [], []];
  const MAX_COUNT = 80;
  let linkDist = 150;
  let mouseLinkDist = 200;
  let burstSparkCount = 28;
  let burstCooldown = 0;
  let burstFlash = { x: -9999, y: -9999, alpha: 0, radius: 0 };
  let rafId = 0;
  let lastFrameTs = 0;
  let lastInteractTs = performance.now();
  let windowFocused = typeof document.hasFocus === "function" ? document.hasFocus() : true;

  // 离屏预烘径向光晕贴图（按深/浅主题各仅生成一次，彻底消除每帧 createRadialGradient 开销）
  let cachedSpriteTheme = null;
  let washSprite = null;

  function ensureWashSprite(dark) {
    if (washSprite && cachedSpriteTheme === dark) return washSprite;
    cachedSpriteTheme = dark;
    const size = 256;
    const off = document.createElement("canvas");
    off.width = size;
    off.height = size;
    const octx = off.getContext("2d");
    if (octx) {
      const rgb = dark ? "255, 255, 255" : "22, 24, 30";
      const half = size / 2;
      const g = octx.createRadialGradient(half, half, 0, half, half, half);
      g.addColorStop(0, `rgba(${rgb}, 1)`);
      g.addColorStop(0.5, `rgba(${rgb}, 0.42)`);
      g.addColorStop(1, `rgba(${rgb}, 0)`);
      octx.fillStyle = g;
      octx.fillRect(0, 0, size, size);
    }
    washSprite = off;
    return washSprite;
  }

  function computeDensity() {
    const area = Math.max(1, w * h);
    const factor = Math.min(1, Math.pow(area / 1280000, 0.85));
    const smallScale = w <= 960 ? 0.72 : 1.0;
    const count = Math.max(16, Math.min(MAX_COUNT, Math.round(MAX_COUNT * factor * smallScale)));
    linkDist = w <= 720 ? 102 : (w <= 1080 ? 124 : 150);
    mouseLinkDist = w <= 720 ? 132 : (w <= 1080 ? 162 : 200);
    burstSparkCount = w <= 720 ? 16 : 28;
    return count;
  }

  function isDarkMode() {
    return document.documentElement.getAttribute("data-theme") === "dark";
  }

  function clamp(val, min, max) {
    return Math.max(min, Math.min(max, val));
  }

  function makeParticle() {
    return {
      x: Math.random() * Math.max(1, w),
      y: Math.random() * Math.max(1, h),
      vx: (Math.random() - 0.5) * 0.40,
      vy: (Math.random() - 0.5) * 0.40,
      bx: 0,
      by: 0,
      glow: 0,
      r: Math.random() * 1.7 + 0.8,
      tone: Math.random() * 0.35 + 0.35,
    };
  }

  function resize(preserveParticles) {
    const prevW = w;
    const prevH = h;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = Math.max(0, window.innerWidth);
    h = Math.max(0, window.innerHeight);
    canvas.width = Math.max(1, Math.round(w * dpr));
    canvas.height = Math.max(1, Math.round(h * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    if (preserveParticles && prevW > 0 && prevH > 0 && w > 0 && h > 0 && particles.length > 0) {
      const sx = w / prevW;
      const sy = h / prevH;
      for (const p of particles) {
        p.x = clamp(p.x * sx, 0, w);
        p.y = clamp(p.y * sy, 0, h);
      }
      for (const ws of washes) {
        ws.x = clamp(ws.x * sx, -100, w + 100);
        ws.y = clamp(ws.y * sy, -100, h + 100);
      }
      const targetCount = computeDensity();
      while (particles.length > targetCount) particles.pop();
      while (particles.length < targetCount) particles.push(makeParticle());
      return true;
    }
    return false;
  }

  function seed() {
    const targetCount = computeDensity();
    particles.length = 0;
    for (let i = 0; i < targetCount; i++) {
      particles.push(makeParticle());
    }
    washes.length = 0;
    for (let k = 0; k < 4; k++) {
      washes.push({
        x: Math.random() * Math.max(1, w),
        y: Math.random() * Math.max(1, h),
        vx: (Math.random() - 0.5) * 0.16,
        vy: (Math.random() - 0.5) * 0.14,
        bx: 0,
        by: 0,
        radius: 220 + Math.random() * 160,
        alpha: 0.045 + Math.random() * 0.035,
      });
    }
  }

  function triggerBurst(cx, cy) {
    lastInteractTs = performance.now();
    mouse.x = mouse.tx = cx;
    mouse.y = mouse.ty = cy;
    mouse.active = true;
    burstCooldown = 36;
    burstFlash = { x: cx, y: cy, alpha: 0.92, radius: 18 };

    for (const p of particles) {
      const dx = p.x - cx;
      const dy = p.y - cy;
      const dist = Math.hypot(dx, dy);
      if (dist > 360) continue;
      const baseAngle = dist > 0.5 ? Math.atan2(dy, dx) : Math.random() * Math.PI * 2;
      const angle = baseAngle + (Math.random() - 0.5) * 0.36;
      const falloff = 1 - dist / 360;
      const impulse = (10 + falloff * 18) * (0.82 + Math.random() * 0.38);
      p.bx = clamp(p.bx + Math.cos(angle) * impulse, -34, 34);
      p.by = clamp(p.by + Math.sin(angle) * impulse, -34, 34);
      p.glow = Math.max(p.glow, 0.45 + falloff * 0.55);
    }

    for (const ws of washes) {
      const dx = ws.x - cx;
      const dy = ws.y - cy;
      const dist = Math.hypot(dx, dy);
      if (dist > 440) continue;
      const angle = dist > 1 ? Math.atan2(dy, dx) : Math.random() * Math.PI * 2;
      const push = (1 - dist / 440) * 4.2;
      ws.bx = clamp(ws.bx + Math.cos(angle) * push, -8, 8);
      ws.by = clamp(ws.by + Math.sin(angle) * push, -8, 8);
    }

    rings.push({ x: cx, y: cy, r: 8, maxR: 250, alpha: 0.72, width: 2.1, speed: 0.16 });
    rings.push({ x: cx, y: cy, r: 4, maxR: 155, alpha: 0.52, width: 1.3, speed: 0.21 });
    while (rings.length > 6) rings.shift();

    for (let i = 0; i < burstSparkCount; i++) {
      const angle = (Math.PI * 2 * i) / burstSparkCount + (Math.random() - 0.5) * 0.25;
      const speed = 6.5 + Math.random() * 13.5;
      sparks.push({
        x: cx,
        y: cy,
        px: cx,
        py: cy,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        r: 1.0 + Math.random() * 1.6,
        alpha: 0.82 + Math.random() * 0.18,
        decay: 0.025 + Math.random() * 0.015,
      });
    }
    while (sparks.length > 96) sparks.shift();
  }

  // 缓存当前可见 Tab 卡片的几何位置，消除 mousemove 时的强制重排
  let cardCache = [];
  let cardCacheTs = 0;
  function invalidateCardCache() {
    cardCacheTs = 0;
  }
  function getActiveCardRects(now) {
    if (cardCacheTs > 0 && (now - cardCacheTs) < 600 && cardCache.length) {
      return cardCache;
    }
    const nodes = document.querySelectorAll(".tab-pane.active .card");
    const list = [];
    for (let i = 0; i < nodes.length; i++) {
      const el = nodes[i];
      const rect = el.getBoundingClientRect();
      list.push({ el, left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom });
    }
    cardCache = list;
    cardCacheTs = now;
    return list;
  }

  let glowRaf = 0;
  let resizeTimer = 0;
  let lastPtrX = -9999;
  let lastPtrY = -9999;
  const reducedMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  window.addEventListener("resize", () => {
    invalidateCardCache();
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const preserved = resize(true);
      if (!preserved) seed();
      invalidateCardCache();
      if (reducedMotion) drawFrame(true, 1);
    }, 100);
  });
  window.addEventListener("scroll", invalidateCardCache, { passive: true, capture: true });
  document.addEventListener("click", invalidateCardCache, { passive: true });

  window.addEventListener("mousemove", e => {
    lastInteractTs = performance.now();
    mouse.tx = e.clientX;
    mouse.ty = e.clientY;
    lastPtrX = e.clientX;
    lastPtrY = e.clientY;
    mouse.active = true;
    if (reducedMotion || glowRaf) return;
    glowRaf = requestAnimationFrame(now => {
      glowRaf = 0;
      const items = getActiveCardRects(now);
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        // 仅更新鼠标附近 240px 内的可见卡片光晕，零重排零多余样式写入
        if (
          lastPtrX >= it.left - 240 && lastPtrX <= it.right + 240 &&
          lastPtrY >= it.top - 240 && lastPtrY <= it.bottom + 240
        ) {
          it.el.style.setProperty("--mx", `${lastPtrX - it.left}px`);
          it.el.style.setProperty("--my", `${lastPtrY - it.top}px`);
        }
      }
    });
  }, { passive: true });

  window.addEventListener("dblclick", e => {
    if (reducedMotion || e.button !== 0) return;
    const t = e.target;
    if (t && t.closest && t.closest("input, textarea, select, [contenteditable], button, a, summary, label, .topo-node, .wnd-modal, .code-box, .ai-output")) {
      return;
    }
    triggerBurst(e.clientX, e.clientY);
  }, { passive: true });

  document.documentElement.addEventListener("mouseleave", () => { mouse.active = false; });
  window.addEventListener("blur", () => {
    windowFocused = false;
    mouse.active = false;
  });
  window.addEventListener("focus", () => {
    windowFocused = true;
    lastInteractTs = performance.now();
  });

  if (typeof MutationObserver !== "undefined") {
    const themeObs = new MutationObserver(() => {
      cachedSpriteTheme = null;
      if (reducedMotion) drawFrame(true, 1);
    });
    themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  }

  // 复用 3 档透明度分桶数组，把 300+ 次独立 stroke 合并为最多 3 次批量绘制
  const bucketCoords = [[], [], []];

  function drawFrame(once, dt) {
    if (w <= 0 || h <= 0) return;
    const step = once ? 0 : dt;
    const damp = base => (step > 0 ? Math.pow(base, step) : 1);

    if (step > 0) {
      mouse.x += (mouse.tx - mouse.x) * (1 - Math.pow(0.86, step));
      mouse.y += (mouse.ty - mouse.y) * (1 - Math.pow(0.86, step));
      if (burstCooldown > 0) burstCooldown = Math.max(0, burstCooldown - step);
    }

    ctx.clearRect(0, 0, w, h);
    const dark = isDarkMode();
    const rgb = dark ? "255, 255, 255" : "22, 24, 30";
    const sprite = ensureWashSprite(dark);

    // 1. 离屏预烘光晕快速贴图（零 gradient 分配）
    const washDamp = damp(0.92);
    for (let k = 0; k < washes.length; k++) {
      const ws = washes[k];
      if (step > 0) {
        ws.x += (ws.vx + ws.bx) * step;
        ws.y += (ws.vy + ws.by) * step;
        ws.bx *= washDamp;
        ws.by *= washDamp;
        if (ws.x < -120) { ws.x = -120; ws.vx = Math.abs(ws.vx); ws.bx = Math.abs(ws.bx) * 0.5; }
        else if (ws.x > w + 120) { ws.x = w + 120; ws.vx = -Math.abs(ws.vx); ws.bx = -Math.abs(ws.bx) * 0.5; }
        if (ws.y < -120) { ws.y = -120; ws.vy = Math.abs(ws.vy); ws.by = Math.abs(ws.by) * 0.5; }
        else if (ws.y > h + 120) { ws.y = h + 120; ws.vy = -Math.abs(ws.vy); ws.by = -Math.abs(ws.by) * 0.5; }
        if (mouse.active && burstCooldown <= 0) {
          const dx = mouse.x - ws.x;
          const dy = mouse.y - ws.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < 144400 && d2 > 1) {
            const inv = 0.16 * step / Math.sqrt(d2);
            ws.x += dx * inv;
            ws.y += dy * inv;
          }
        }
      }
      ctx.globalAlpha = dark ? ws.alpha * 1.9 : ws.alpha * 1.7;
      const r = ws.radius;
      ctx.drawImage(sprite, ws.x - r, ws.y - r, r * 2, r * 2);
    }

    if (mouse.active && !once) {
      ctx.globalAlpha = dark ? 0.14 : 0.085;
      ctx.drawImage(sprite, mouse.x - 300, mouse.y - 300, 600, 600);
    }

    if (burstFlash.alpha > 0.01) {
      if (step > 0) {
        burstFlash.radius += (170 - burstFlash.radius) * (1 - Math.pow(0.78, step));
        burstFlash.alpha *= damp(0.82);
      }
      ctx.globalAlpha = burstFlash.alpha * (dark ? 0.55 : 0.34);
      const fr = burstFlash.radius;
      ctx.drawImage(sprite, burstFlash.x - fr, burstFlash.y - fr, fr * 2, fr * 2);
    }
    ctx.globalAlpha = 1;

    // 2. 冲击波环
    const ringDamp = damp(0.90);
    for (let i = rings.length - 1; i >= 0; i--) {
      const rg = rings[i];
      if (step > 0) {
        rg.r += (rg.maxR - rg.r) * (1 - Math.pow(1 - rg.speed, step));
        rg.alpha *= ringDamp;
      }
      if (rg.alpha < 0.015) {
        rings.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(rg.x, rg.y, rg.r, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(${rgb}, ${rg.alpha * (dark ? 0.65 : 0.42)})`;
      ctx.lineWidth = rg.width;
      ctx.stroke();
    }

    // 3. 粒子位置更新 + 平方距离筛选分桶合批圆点与连线
    bucketCoords[0].length = 0;
    bucketCoords[1].length = 0;
    bucketCoords[2].length = 0;
    dotBuckets[0].length = 0;
    dotBuckets[1].length = 0;
    dotBuckets[2].length = 0;
    const linkDistSq = linkDist * linkDist;
    const linkNearSq = (linkDist * 0.34) * (linkDist * 0.34);
    const linkMidSq = (linkDist * 0.67) * (linkDist * 0.67);
    const mouseLinkDistSq = mouseLinkDist * mouseLinkDist;
    const pDamp = damp(0.915);
    const glowDamp = damp(0.93);
    const n = particles.length;

    for (let i = 0; i < n; i++) {
      const p = particles[i];
      if (step > 0) {
        p.x += (p.vx + p.bx) * step;
        p.y += (p.vy + p.by) * step;
        p.bx *= pDamp;
        p.by *= pDamp;
        p.glow *= glowDamp;
        if (Math.abs(p.bx) < 0.01) p.bx = 0;
        if (Math.abs(p.by) < 0.01) p.by = 0;

        if (p.x < 0) { p.x = 0; p.vx = Math.abs(p.vx); p.bx = Math.abs(p.bx) * 0.7; }
        else if (p.x > w) { p.x = w; p.vx = -Math.abs(p.vx); p.bx = -Math.abs(p.bx) * 0.7; }
        if (p.y < 0) { p.y = 0; p.vy = Math.abs(p.vy); p.by = Math.abs(p.by) * 0.7; }
        else if (p.y > h) { p.y = h; p.vy = -Math.abs(p.vy); p.by = -Math.abs(p.by) * 0.7; }

        if (mouse.active && burstCooldown <= 0) {
          const dx = mouse.x - p.x;
          const dy = mouse.y - p.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < 44100 && d2 > 1) {
            const inv = 0.28 * step / Math.sqrt(d2);
            p.x += dx * inv;
            p.y += dy * inv;
          }
        }
      }

      const pr = p.r + p.glow * 1.45;
      const pAlpha = Math.min(1, (dark ? 0.68 : p.tone) + p.glow * 0.32);
      const pBucket = pAlpha > 0.78 ? 2 : (pAlpha > 0.54 ? 1 : 0);
      dotBuckets[pBucket].push(p.x, p.y, pr);

      for (let j = i + 1; j < n; j++) {
        const q = particles[j];
        const dx = p.x - q.x;
        const dy = p.y - q.y;
        const d2 = dx * dx + dy * dy;
        if (d2 < linkDistSq) {
          // 平方距离阈值免 Math.sqrt（ratio > 0.66 => d < 0.34*linkDist；ratio > 0.33 => d < 0.67*linkDist）
          const bIdx = d2 < linkNearSq ? 2 : (d2 < linkMidSq ? 1 : 0);
          bucketCoords[bIdx].push(p.x, p.y, q.x, q.y);
        }
      }

      if (mouse.active && !once && burstCooldown <= 12) {
        const dx = p.x - mouse.x;
        const dy = p.y - mouse.y;
        const dm2 = dx * dx + dy * dy;
        if (dm2 < mouseLinkDistSq) {
          const dm = Math.sqrt(dm2);
          const linkFade = burstCooldown > 0 ? (1 - burstCooldown / 12) : 1;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = `rgba(${rgb}, ${(1 - dm / mouseLinkDist) * (dark ? 0.48 : 0.30) * linkFade})`;
          ctx.lineWidth = dark ? 1.05 : 0.9;
          ctx.stroke();
        }
      }
    }

    // 批量提交粒子圆点（80+ 粒子合并为 3 次 fill，降低 >90% 绘制调用）
    const dotAlphas = dark ? [0.56, 0.72, 0.92] : [0.42, 0.62, 0.85];
    for (let b = 0; b < 3; b++) {
      const arr = dotBuckets[b];
      if (!arr.length) continue;
      ctx.beginPath();
      for (let k = 0; k < arr.length; k += 3) {
        ctx.moveTo(arr[k] + arr[k + 2], arr[k + 1]);
        ctx.arc(arr[k], arr[k + 1], arr[k + 2], 0, Math.PI * 2);
      }
      ctx.fillStyle = `rgba(${rgb}, ${dotAlphas[b]})`;
      ctx.fill();
    }

    // 批量提交粒子连线（仅 1~3 次 stroke）
    const baseLinkAlpha = dark ? 0.26 : 0.16;
    const bucketWeights = [0.22, 0.52, 0.84];
    ctx.lineWidth = dark ? 0.8 : 0.72;
    for (let b = 0; b < 3; b++) {
      const arr = bucketCoords[b];
      if (!arr.length) continue;
      ctx.beginPath();
      for (let k = 0; k < arr.length; k += 4) {
        ctx.moveTo(arr[k], arr[k + 1]);
        ctx.lineTo(arr[k + 2], arr[k + 3]);
      }
      ctx.strokeStyle = `rgba(${rgb}, ${(baseLinkAlpha * bucketWeights[b]).toFixed(3)})`;
      ctx.stroke();
    }

    // 4. 爆裂星屑短尾迹
    const sparkDamp = damp(0.90);
    for (let i = sparks.length - 1; i >= 0; i--) {
      const sp = sparks[i];
      if (step > 0) {
        sp.px = sp.x;
        sp.py = sp.y;
        sp.x += sp.vx * step;
        sp.y += sp.vy * step;
        sp.vx *= sparkDamp;
        sp.vy *= sparkDamp;
        sp.alpha -= sp.decay * step;
      }
      if (sp.alpha <= 0.02) {
        sparks.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.moveTo(sp.px, sp.py);
      ctx.lineTo(sp.x, sp.y);
      ctx.strokeStyle = `rgba(${rgb}, ${sp.alpha * (dark ? 0.85 : 0.58)})`;
      ctx.lineWidth = sp.r * 0.9;
      ctx.lineCap = "round";
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(sp.x, sp.y, sp.r * 0.65, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${rgb}, ${sp.alpha * (dark ? 0.95 : 0.68)})`;
      ctx.fill();
    }
  }

  function loop(now) {
    rafId = 0;
    if (document.hidden || reducedMotion) return;
    // 前台聚焦或近 8 秒内有交互/爆裂动画时：满血原生高刷（60/120/144Hz 零限帧）；
    // 仅在窗口失焦且静置超过 8 秒后才温和降至 ~28 FPS 省电
    const isActive = windowFocused || (now - lastInteractTs) < 8000 || burstCooldown > 0 || sparks.length > 0 || rings.length > 0;
    if (!isActive && lastFrameTs > 0 && (now - lastFrameTs) < 36) {
      rafId = requestAnimationFrame(loop);
      return;
    }
    const dt = lastFrameTs > 0 ? clamp((now - lastFrameTs) / 16.667, 0.2, 2.5) : 1;
    lastFrameTs = now;
    drawFrame(false, dt);
    rafId = requestAnimationFrame(loop);
  }

  function startLoop() {
    if (reducedMotion || document.hidden || rafId) return;
    lastFrameTs = 0;
    rafId = requestAnimationFrame(loop);
  }

  function stopLoop() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    lastFrameTs = 0;
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopLoop();
    } else {
      lastInteractTs = performance.now();
      startLoop();
    }
  });

  resize(false);
  seed();
  if (reducedMotion) {
    drawFrame(true, 1);
  } else {
    startLoop();
  }
})();
