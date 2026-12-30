// JavaScript sample for the polyglot Phantm demo.
const cp = require('child_process');

function renderReport(input) {
  const decoy = "eval('decoy')";
  return cp.exec(input);
}
