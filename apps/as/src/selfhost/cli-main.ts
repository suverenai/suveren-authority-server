/** Entry of dist-runtime/cli.js (the `suveren-as` command). */
import { runCli } from './cli';

runCli(process.argv.slice(2), { out: (l) => console.log(l), err: (l) => console.error(l) }).then(
  (code) => process.exit(code),
  (e) => { console.error(`suveren-as: ${e instanceof Error ? e.message : String(e)}`); process.exit(1); },
);
