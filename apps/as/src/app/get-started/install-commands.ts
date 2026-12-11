/**
 * The install commands on /get-started (step 3).
 *
 * Hosted (asUrl null): the commands are exactly the ones this page always showed; the gateway then uses its
 * default Authority Server (https://www.suveren.ai).
 *
 * Self-hosted: a gateway installed from a company's own Authority Server page must connect to THAT server, so the
 * commands carry its public address (SITE_URL). Flag and variable names are the gateway's own
 * (suveren-gateway bundle/bin/suveren-gateway.js): `start --as-url <url>` (saved for next time) for npm, and the
 * environment variable `SUVEREN_AS_URL` for the Docker image (which runs server.js directly, no CLI flags).
 */

export type CommandMethod = 'npm' | 'docker';

// Re-entrant Docker command: clears any previous container (by name or
// by port) before starting. Safe on first install AND on re-install.
const DOCKER_PREFIX =
  'docker rm -f suveren-gateway 2>/dev/null; docker ps -q --filter publish=7400 --filter publish=7430 | xargs -r docker rm -f; docker pull ghcr.io/suverenai/suveren-gateway:latest && docker run -d --name suveren-gateway -p 127.0.0.1:7400:3000 -p 127.0.0.1:7430:3030 -v $HOME/.suveren:/app/data';
const DOCKER_IMAGE = 'ghcr.io/suverenai/suveren-gateway';
const NPM_CMD =
  'npm install -g @suveren/gateway && suveren-gateway start --detach';

/** A shell word: left bare when it is plainly safe (a normal https address), single-quoted otherwise. */
function shellWord(value: string): string {
  if (/^[A-Za-z0-9:/._~-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Self-hosted Windows installer step: the command IT runs after installing, so the gateway connects to this server
 * (`suveren-gateway config set as-url <url>`, the gateway's own command). Quoted like the other commands.
 */
export function windowsAsUrlCommand(asUrl: string): string {
  return `suveren-gateway config set as-url ${shellWord(asUrl)}`;
}

/** The command for one install method. `asUrl` null = hosted, unchanged. */
export function installCommand(method: CommandMethod, asUrl: string | null): string {
  if (method === 'npm') {
    return asUrl ? `${NPM_CMD} --as-url ${shellWord(asUrl)}` : NPM_CMD;
  }
  return asUrl
    ? `${DOCKER_PREFIX} -e SUVEREN_AS_URL=${shellWord(asUrl)} ${DOCKER_IMAGE}`
    : `${DOCKER_PREFIX} ${DOCKER_IMAGE}`;
}
