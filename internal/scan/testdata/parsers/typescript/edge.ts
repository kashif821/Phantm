import { exec as runCommand } from '@cp';
import { spawn } from 'node:child_process';
import * as fsP from 'fs/promises';

async function run(input: string, url: string): Promise<void> {
  runCommand(input);
  spawn(input);
  const re = /eval\(/;
  const tpl = `x=${eval(input)}`;
  await fetch(url);
  document.write(input);
  const fn = new Function('return 1');
  await fsP.writeFile(url, input);
}
