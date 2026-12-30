const cp = require('node:child_process');
const { execSync: runSync } = require('child_process');
const fs = require('fs/promises');

function run(input, url) {
  const re = /eval\(/;
  const text = "eval('string')";
  const tpl = `value: ${eval(input)}`;
  cp.spawn("sh");
  runSync("ls");
  fetch(url);
  el.innerHTML = input;
  obj.insertAdjacentHTML('beforeend', input);
  fs.readFile(url);
}

const load = (url) => fetch(url);
