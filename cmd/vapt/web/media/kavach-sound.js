/* Kavach landing: background music.
   Browsers refuse to play sound before the visitor interacts with the page,
   so this tries to start immediately and, if blocked, starts on the first
   click, tap or key press (clicking Skip on the intro counts). */
(function () {
  'use strict';

  var script = document.currentScript;
  var SRC = new URL('guardian-of-the-divine-gate.mp3', script && script.src ? script.src : location.href).href;
  var KEY = 'kavach-sound';
  var MAX_VOLUME = 0.4;

  function read() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function write(v) { try { localStorage.setItem(KEY, v); } catch (e) {} }

  var wantSound = read() !== 'off';
  var playing = false;
  var hintShown = false;
  var fadeFrame = 0;

  var audio = new Audio();
  audio.loop = true;
  audio.preload = 'auto';
  audio.volume = 0;
  audio.src = SRC;

  var css = [
    '.kv-snd{position:fixed;left:16px;bottom:calc(16px + env(safe-area-inset-bottom,0px));z-index:2147483000;width:44px;height:44px;padding:0;border-radius:50%;border:1px solid rgba(176,134,43,.55);background:rgba(255,252,246,.9);-webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);color:#8a6420;display:grid;place-items:center;cursor:pointer;box-shadow:0 6px 20px rgba(70,48,12,.16);transition:transform .2s ease,box-shadow .2s ease}',
    '.kv-snd:hover{transform:translateY(-2px);box-shadow:0 10px 24px rgba(70,48,12,.22)}',
    '.kv-snd:focus-visible,.kv-hint:focus-visible{outline:2px solid #b0862b;outline-offset:3px}',
    '.kv-snd i{display:flex;gap:2px;align-items:flex-end;height:16px}',
    '.kv-snd b{display:block;width:3px;height:100%;border-radius:2px;background:currentColor;transform-origin:bottom;transform:scaleY(.25)}',
    '.kv-snd.on b{animation:kvEq 1s ease-in-out infinite}',
    '.kv-snd.on b:nth-child(2){animation-delay:-.3s}.kv-snd.on b:nth-child(3){animation-delay:-.6s}.kv-snd.on b:nth-child(4){animation-delay:-.15s}',
    '.kv-snd:not(.on)::after{content:"";position:absolute;left:50%;top:50%;width:26px;height:2px;margin:-1px 0 0 -13px;border-radius:2px;background:currentColor;transform:rotate(-45deg)}',
    '@keyframes kvEq{0%,100%{transform:scaleY(.25)}50%{transform:scaleY(1)}}',
    '@media (prefers-reduced-motion:reduce){.kv-snd.on b{animation:none;transform:scaleY(.7)}.kv-snd,.kv-hint{transition:none}}',
    '.kv-hint{position:fixed;left:68px;bottom:calc(23px + env(safe-area-inset-bottom,0px));z-index:2147483000;padding:9px 14px;border-radius:999px;border:1px solid rgba(176,134,43,.55);background:rgba(255,252,246,.94);-webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);color:#6b4d16;font:600 13px/1 system-ui,-apple-system,"Segoe UI",sans-serif;cursor:pointer;box-shadow:0 6px 20px rgba(70,48,12,.16);opacity:0;pointer-events:none;transition:opacity .4s ease}',
    '.kv-hint.show{opacity:1;pointer-events:auto}'
  ].join('\n');

  var btn, hint;

  function sync() {
    if (!btn) return;
    var on = wantSound && playing;
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.setAttribute('aria-label', on ? 'Mute music' : 'Play music');
    btn.title = on ? 'Mute music' : 'Play music';
    if (on) hint.classList.remove('show');
  }

  function fadeTo(target, ms, done) {
    cancelAnimationFrame(fadeFrame);
    var from = audio.volume;
    var t0 = performance.now();
    (function step(now) {
      var k = Math.min(1, (now - t0) / ms);
      audio.volume = Math.max(0, Math.min(1, from + (target - from) * k));
      if (k < 1) fadeFrame = requestAnimationFrame(step);
      else if (done) done();
    })(t0);
  }

  function showHint() {
    if (hintShown || !wantSound || !hint) return;
    hintShown = true;
    hint.classList.add('show');
    setTimeout(function () { hint.classList.remove('show'); }, 9000);
  }

  function start() {
    if (!wantSound || playing) return;
    var p = audio.play();
    var ok = function () {
      playing = true;
      unbind();
      fadeTo(MAX_VOLUME, 1600);
      sync();
    };
    var blocked = function () {
      playing = false;
      showHint();
      sync();
    };
    if (p && p.then) p.then(ok, blocked); else ok();
  }

  function stop() {
    playing = false;
    fadeTo(0, 400, function () { audio.pause(); });
    sync();
  }

  function onGesture(e) {
    if (btn && btn.contains(e.target)) return;
    start();
  }
  var events = ['pointerdown', 'touchstart', 'keydown'];
  function bind() { events.forEach(function (n) { document.addEventListener(n, onGesture, true); }); }
  function unbind() { events.forEach(function (n) { document.removeEventListener(n, onGesture, true); }); }

  function enable() { wantSound = true; write('on'); start(); }

  function mount() {
    var style = document.createElement('style');
    style.textContent = css;
    document.head.appendChild(style);

    btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kv-snd';
    btn.innerHTML = '<i aria-hidden="true"><b></b><b></b><b></b><b></b></i>';
    btn.addEventListener('click', function () {
      if (wantSound && playing) { wantSound = false; write('off'); stop(); }
      else enable();
    });

    hint = document.createElement('button');
    hint.type = 'button';
    hint.className = 'kv-hint';
    hint.textContent = 'Tap for sound';
    hint.addEventListener('click', enable);

    document.body.appendChild(btn);
    document.body.appendChild(hint);
    sync();

    if (wantSound) { bind(); start(); }
  }

  // Pause when the tab is hidden, resume when it comes back.
  document.addEventListener('visibilitychange', function () {
    if (!playing) return;
    if (document.hidden) audio.pause();
    else if (wantSound) audio.play().catch(function () {});
  });

  // If the file is missing, remove the controls instead of leaving a dead button.
  audio.addEventListener('error', function () {
    unbind();
    if (btn) btn.remove();
    if (hint) hint.remove();
  });

  if (document.body) mount();
  else document.addEventListener('DOMContentLoaded', mount);
})();
