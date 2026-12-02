import { createHash, createPrivateKey, createPublicKey, sign, randomUUID } from 'node:crypto';

const SHAPE = 'VM.Standard.A1.Flex';
const NAME = 'Oracle-A1-Retry';
const VERSION = '20160918';
const LAUNCH_DELAY_MS = 3_000;
const THROTTLE_BACKOFF_MS = [5_000, 10_000];
const WORK_BUDGET_MS = 155_000;
const PROBE_INTERVAL_MS = 5 * 60_000;

export const A1_LAUNCH_SPECS = [
  { ocpus: 2, memoryGB: 12 },
  { ocpus: 1, memoryGB: 6 },
  { ocpus: 1, memoryGB: 4 },
  { ocpus: 1, memoryGB: 2 },
].map(({ ocpus, memoryGB }) => ({ shape: SHAPE, ocpus, memoryGB, bootVolumeGB: 50 }));

export class OracleError extends Error {
  constructor(status, code, message, requestId = null) {
    super(`${code || 'OCIError'} (HTTP ${status}): ${message || 'Unexpected Oracle response'}`);
    this.name = 'OracleError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.oracleMessage = message || null;
  }
}

export function signingKey(privatePem, fingerprint) {
  let key;
  try {
    key = createPrivateKey(privatePem);
  } catch {
    throw new Error('OCI_API_KEY must contain a complete, unencrypted RSA private PEM key.');
  }
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error('OCI_API_KEY must be an RSA API signing key, not an SSH key.');
  }
  const der = createPublicKey(key).export({ type: 'spki', format: 'der' });
  const actual = createHash('md5').update(der).digest('hex').match(/../g).join(':');
  if (actual !== fingerprint.toLowerCase()) {
    throw new Error('OCI_FINGERPRINT does not match OCI_API_KEY.');
  }
  return key;
}

export function signedHeaders({ method, url, body, key, tenancy, user, fingerprint, date = new Date() }) {
  const target = new URL(url);
  const headers = { host: target.host, date: date.toUTCString() };
  const toSign = ['(request-target)', 'host', 'date'];
  if (body !== undefined) {
    headers['x-content-sha256'] = createHash('sha256').update(body, 'utf8').digest('base64');
    headers['content-type'] = 'application/json';
    headers['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    toSign.push('x-content-sha256', 'content-type', 'content-length');
  }
  const signingString = toSign.map(name => name === '(request-target)'
    ? `(request-target): ${method.toLowerCase()} ${target.pathname}${target.search}`
    : `${name}: ${headers[name]}`).join('\n');
  const signature = sign('RSA-SHA256', Buffer.from(signingString), key).toString('base64');
  headers.authorization = `Signature version="1",keyId="${tenancy}/${user}/${fingerprint}",algorithm="rsa-sha256",headers="${toSign.join(' ')}",signature="${signature}"`;
  return { headers, signingString };
}

function requestUrl(service, region, path, query = {}) {
  const params = [];
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null) {
      params.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
    }
  }
  const domain = service === 'identity' ? 'oci.oraclecloud.com' : 'oraclecloud.com';
  return `https://${service}.${region}.${domain}/${VERSION}/${path}${params.length ? `?${params.join('&')}` : ''}`;
}

// Cache the validated key in warm Lambda environments without retaining another PEM copy.
let cachedKey;

export function oracleClient(config, request = fetch) {
  const keyId = createHash('sha256').update(config.apiKey).update('\0').update(config.fingerprint.toLowerCase()).digest('hex');
  if (cachedKey?.id !== keyId) {
    cachedKey = { id: keyId, key: signingKey(config.apiKey, config.fingerprint) };
  }
  const key = cachedKey.key;

  async function call(service, method, path, query = {}, payload, requestHeaders = {}) {
    const url = requestUrl(service, config.region, path, query);
    const body = JSON.stringify(payload);
    const { headers } = signedHeaders({
      method, url, body, key, tenancy: config.tenancy,
      user: config.user, fingerprint: config.fingerprint,
    });
    Object.assign(headers, requestHeaders);
    let response;
    try {
      response = await request(url, {
        method, headers, ...(body === undefined ? {} : { body }),
        signal: AbortSignal.timeout(method === 'POST' ? 20_000 : 15_000),
      });
    } catch (error) {
      throw new Error(`Oracle ${method} ${path} could not complete: ${error.message}. Check connectivity and the Oracle console before trying again.`);
    }
    const responseText = await response.text();
    const oracleRequestId = response.headers.get('opc-request-id');
    let data;
    try {
      data = responseText ? JSON.parse(responseText) : null;
    } catch {
      if (!response.ok) {
        throw new OracleError(response.status, null,
          `Non-JSON response: ${responseText.replace(/[\r\n]+/g, ' ').slice(0, 200)}`, oracleRequestId);
      }
      throw new Error(`Oracle ${method} ${path} returned non-JSON HTTP ${response.status}`);
    }
    if (!response.ok) {
      throw new OracleError(response.status, data?.code, data?.message, oracleRequestId);
    }
    return { data, nextPage: response.headers.get('opc-next-page'), oracleRequestId };
  }

  return {
    async *list(service, path, query) {
      let page;
      const seenPages = new Set();
      for (let n = 0; n < 100; n++) {
        const response = await call(service, 'GET', path, page ? { ...query, page } : (query ?? {}));
        if (!Array.isArray(response.data)) {
          throw new Error(`Oracle ${path} returned an unexpected data type`);
        }
        yield* response.data;
        if (!response.nextPage) return;
        if (seenPages.has(response.nextPage)) {
          throw new Error(`Oracle ${path} repeated a page token; stopping to prevent extra API calls.`);
        }
        seenPages.add(response.nextPage);
        page = response.nextPage;
      }
      throw new Error(`Oracle ${path} returned more than 100 pages; stopping safely.`);
    },
    launch(details, retryToken) {
      return call('iaas', 'POST', 'instances', {}, details,
        retryToken ? { 'opc-retry-token': retryToken } : {});
    },
    capacityReport(domain, specs) {
      return call('iaas', 'POST', 'computeCapacityReports', {}, {
        availabilityDomain: domain,
        compartmentId: config.tenancy,
        shapeAvailabilities: specs.map(spec => ({
          instanceShape: spec.shape,
          instanceShapeConfig: { ocpus: spec.ocpus, memoryInGBs: spec.memoryGB },
        })),
      });
    },
  };
}

export function isCapacityError(error) {
  return error instanceof OracleError && error.status !== 429 &&
    (/^(OutOfHostCapacity|OutOfCapacity)$/i.test(error.code || '') ||
     /out of (host )?capacity/i.test(error.oracleMessage || ''));
}

export function launchRetryToken(config, domain, attemptId, spec = A1_LAUNCH_SPECS[0]) {
  return createHash('sha256')
    .update([config.tenancy, config.compartment, config.subnet, domain,
      attemptId, spec.shape, spec.ocpus, spec.memoryGB].join('|'))
    .digest('hex');
}

export function isUsableImage(image) {
  return image.lifecycleState === 'AVAILABLE' &&
    /Canonical-Ubuntu-24\.04-.*aarch64/i.test(image.displayName || '') &&
    !/minimal/i.test(image.displayName || '');
}

export async function retryOnce(client, config, {
  log = console.log,
  disable = () => {},
  onEvent = () => {},
  attemptId = randomUUID(),
  probeAt = Date.now(),
} = {}) {
  const deadline = Date.now() + WORK_BUDGET_MS;
  for await (const instance of client.list('iaas', 'instances', {
    compartmentId: config.compartment, limit: 100,
  })) {
    if (instance.shape === SHAPE &&
        instance.lifecycleState !== 'TERMINATED' &&
        instance.lifecycleState !== 'TERMINATING') {
      log(`An A1 instance already exists in the configured compartment (${instance.id}). No new instance requested.`);
      onEvent({ type: 'existing', instanceId: instance.id, lifecycleState: instance.lifecycleState });
      await disable();
      return 'existing';
    }
  }

  let image;
  async function getImage() {
    if (image) return image;
    for await (const candidate of client.list('iaas', 'images', {
      compartmentId: config.compartment,
      operatingSystem: 'Canonical Ubuntu',
      operatingSystemVersion: '24.04',
      lifecycleState: 'AVAILABLE',
      shape: SHAPE,
      sortBy: 'TIMECREATED',
      sortOrder: 'DESC',
    })) {
      if (isUsableImage(candidate)) {
        image = candidate;
        return image;
      }
    }
    throw new Error('No compatible standard Ubuntu 24.04 AArch64 image found for A1 Flex.');
  }

  const domains = [];
  for await (const domain of client.list('identity', 'availabilityDomains', {
    compartmentId: config.tenancy,
  })) {
    domains.push(domain.name);
  }
  if (!domains.length) throw new Error('Oracle reported no availability domains.');
  // Stable ordering makes successive five-minute slots cover every size/domain pair.
  const slot = Math.floor(probeAt / PROBE_INTERVAL_MS) % (domains.length * A1_LAUNCH_SPECS.length);
  const probeDomain = [...domains].sort()[slot % domains.length];
  const probeSpec = A1_LAUNCH_SPECS[Math.floor(slot / domains.length)];

  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  const capacityReports = new Map();
  let attemptedLaunch = false;
  let throttledError;

  function checkTime() {
    if (Date.now() >= deadline) {
      throw new Error('Capacity check incomplete: 155-second work budget reached. Unchecked configurations remain UNKNOWN.');
    }
  }

  async function retryThrottling(task, label) {
    for (let retry = 0; ; retry++) {
      checkTime();
      try {
        return await task();
      } catch (error) {
        if (!(error instanceof OracleError && error.status === 429) ||
            retry >= THROTTLE_BACKOFF_MS.length) throw error;
        const delay = THROTTLE_BACKOFF_MS[retry];
        if (Date.now() + delay >= deadline) throw error;
        log(`${label}: HTTP 429; retrying the same request in ${delay / 1_000}s (${retry + 1}/${THROTTLE_BACKOFF_MS.length}).`);
        await wait(delay);
      }
    }
  }

  for (const domain of domains) {
    checkTime();
    try {
      const result = await retryThrottling(
        () => client.capacityReport(domain, A1_LAUNCH_SPECS),
        `Capacity report for ${domain}`,
      );
      const entries = result.data?.shapeAvailabilities;
      capacityReports.set(domain, Array.isArray(entries) ? entries : []);
    } catch (error) {
      if (error instanceof OracleError && error.status === 429) throttledError ??= error;
      log(`Capacity report unavailable for ${domain}: ${error.message}. Will try launching directly where necessary.`);
      capacityReports.set(domain, []);
    }
  }

  function reportedAvailability(domain, spec) {
    let availability;
    for (const entry of capacityReports.get(domain)) {
      if (entry.instanceShape !== spec.shape ||
          Number(entry.instanceShapeConfig?.ocpus) !== spec.ocpus ||
          Number(entry.instanceShapeConfig?.memoryInGBs) !== spec.memoryGB) continue;
      if (entry.availabilityStatus === 'AVAILABLE') return 'AVAILABLE';
      if (entry.availabilityStatus !== 'OUT_OF_HOST_CAPACITY') availability = 'UNKNOWN';
      else availability ??= 'OUT_OF_HOST_CAPACITY';
    }
    return availability ?? 'UNKNOWN';
  }

  let unresolved = false;
  for (const spec of A1_LAUNCH_SPECS) {
    const size = `${spec.ocpus} OCPU / ${spec.memoryGB} GB`;
    for (const domain of domains) {
      checkTime();
      onEvent({ type: 'attempting', domain, spec });

      const availability = reportedAvailability(domain, spec);
      const probe = !throttledError && domain === probeDomain && spec === probeSpec;
      if (availability === 'OUT_OF_HOST_CAPACITY' && !probe) {
        log(`Oracle capacity report: NO_CAPACITY for A1 (${size}) in ${domain}.`);
        onEvent({ type: 'no-capacity', domain, spec, oracleCode: 'OutOfHostCapacity',
          httpStatus: null, oracleRequestId: null, oracleMessage: 'Oracle capacity report: OUT_OF_HOST_CAPACITY' });
        continue;
      }
      if (attemptedLaunch) await wait(LAUNCH_DELAY_MS);
      attemptedLaunch = true;
      checkTime();
      log(`Oracle capacity report: ${availability} for A1 (${size}) in ${domain}; ${availability === 'OUT_OF_HOST_CAPACITY' ? 'attempting scheduled direct launch probe' : 'attempting launch'} ...`);
      try {
        const launchImage = await getImage();
        const details = {
          availabilityDomain: domain,
          compartmentId: config.compartment,
          shape: spec.shape,
          shapeConfig: { ocpus: spec.ocpus, memoryInGBs: spec.memoryGB },
          displayName: NAME,
          sourceDetails: { sourceType: 'image', imageId: launchImage.id, bootVolumeSizeInGBs: spec.bootVolumeGB },
          createVnicDetails: { subnetId: config.subnet, assignPublicIp: true },
          metadata: { ssh_authorized_keys: config.sshPublicKey },
        };
        const token = launchRetryToken(config, domain, attemptId, spec);
        const { data, oracleRequestId } = await retryThrottling(
          () => client.launch(details, token), `A1 launch (${size}) in ${domain}`);
        if (!data?.id) throw new Error('Oracle returned success without an instance ID. Check the console before retrying.');
        onEvent({ type: 'launched', domain, spec, instanceId: data.id, oracleRequestId });
        log(`Oracle accepted instance ${data.id} (${size}) in ${domain}.`);
      } catch (error) {
        const oracleError = error instanceof OracleError ? error : null;
        const throttled = oracleError?.status === 429;
        const capacity = isCapacityError(error);
        onEvent({ type: throttled ? 'throttled' : capacity ? 'no-capacity' : 'failed',
          domain, spec, oracleCode: oracleError?.code || null,
          httpStatus: oracleError?.status ?? null,
          oracleRequestId: oracleError?.requestId ?? null,
          oracleMessage: oracleError?.oracleMessage ?? null });
        if (throttled) {
          throttledError ??= error;
          unresolved = true;
          log(`A1 (${size}) in ${domain}: launch capacity UNKNOWN because Oracle still throttles.`);
          continue;
        }
        if (!capacity) throw error;
        log(`No capacity for A1 (${size}) in ${domain}; Oracle returned ${error.code || 'capacity error'} (HTTP ${error.status}): ${String(error.oracleMessage || 'No explanation').replaceAll(/[\r\n]+/g, ' ').slice(0, 400)}`);
        continue;
      }
      await disable();
      return 'launched';
    }
  }
  if (unresolved) {
    log('Some A1 configurations could not be confirmed because Oracle continued rate-limiting them; capacity remains UNKNOWN.');
    throw throttledError;
  }
  log(`Oracle reported NO_CAPACITY for all ${A1_LAUNCH_SPECS.length} sizes in all ${domains.length} availability domains; future checks depend on the scheduler.`);
  return 'no-capacity';
}

export function readConfig(env) {
  const inputs = {
    user: env.OCI_USER,
    tenancy: env.OCI_TENANCY,
    fingerprint: env.OCI_FINGERPRINT,
    region: env.OCI_REGION,
    compartment: env.OCI_COMPARTMENT,
    subnet: env.OCI_SUBNET,
    sshPublicKey: env.OCI_SSH_PUBLIC_KEY,
    apiKey: env.OCI_API_KEY,
  };
  for (const [name, value] of Object.entries(inputs)) {
    const trimmed = value?.trim();
    if (!trimmed) throw new Error(`Missing Oracle setting: ${name}.`);
    if (name !== 'apiKey') inputs[name] = trimmed;
  }
  if (!/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+[A-Za-z0-9+/]+={0,2}(?:[ \t]+[^\r\n]*)?$/.test(inputs.sshPublicKey)) {
    throw new Error('OCI_SSH_PUBLIC_KEY must contain one OpenSSH public key, not an Oracle API PEM or multiple lines.');
  }
  if (!/^[a-z0-9-]+$/.test(inputs.region)) throw new Error('Invalid OCI_REGION.');
  return inputs;
}
