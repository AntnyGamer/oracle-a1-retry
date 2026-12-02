import { A1_LAUNCH_SPECS, oracleClient, readConfig, retryOnce, OracleError } from './retry.mjs';

const [primary, fallback] = A1_LAUNCH_SPECS;

async function disableAwsSchedule() {
  const name = process.env.OCI_A1_SCHEDULE_NAME;
  if (!name) {
    console.warn('A1 exists or launched, but OCI_A1_SCHEDULE_NAME is not set. Disable the AWS schedule manually.');
    return { status: 'NOT_CONFIGURED' };
  }

  const group = process.env.OCI_A1_SCHEDULE_GROUP || 'default';

  try {
    const { SchedulerClient, GetScheduleCommand, UpdateScheduleCommand } =
      await import('@aws-sdk/client-scheduler');

    const scheduler = new SchedulerClient({});

    try {
      const current = await scheduler.send(new GetScheduleCommand({
        Name: name,
        GroupName: group,
      }));

      if (current.State === 'DISABLED') {
        return { status: 'ALREADY_DISABLED', name, group };
      }

      const fields = [
        'ActionAfterCompletion',
        'Description',
        'EndDate',
        'FlexibleTimeWindow',
        'KmsKeyArn',
        'ScheduleExpression',
        'ScheduleExpressionTimezone',
        'StartDate',
        'Target',
      ];

      const original = {};
      for (const field of fields) {
        if (current[field] !== undefined) original[field] = current[field];
      }

      await scheduler.send(new UpdateScheduleCommand({
        Name: name,
        GroupName: group,
        ...original,
        State: 'DISABLED',
      }));

      console.log(`Disabled AWS schedule ${group}/${name} after finding an A1 instance.`);
      return { status: 'DISABLED', name, group };
    } finally {
      scheduler.destroy();
    }
  } catch (error) {
    console.warn(`Could not disable AWS schedule ${group}/${name}: ${error.message}`);
    return { status: 'FAILED', name, group, reason: error.message };
  }
}

export const handler = async (_event, context) => {
  const started = Date.now();

  const report = {
    status: 'RUNNING',
    message: '',
    checkedAt: new Date(started).toISOString(),
    durationMs: null,
    completedAt: null,
    requestId: context?.awsRequestId ?? null,
    region: null,
    requestedInstance: primary,
    fallbackInstance: fallback,
    requestedInstances: A1_LAUNCH_SPECS,
    availabilityDomains: [],
    instance: null,
    schedule: { status: 'UNCHANGED' },
  };

  // retryOnce emits each outcome before starting the next attempt.
  const latestAttempt = () => report.availabilityDomains.at(-1);

  const markAttempt = result => ({ oracleCode, httpStatus, oracleRequestId, oracleMessage }) => {
    const entry = latestAttempt();
    if (entry) Object.assign(entry, { result, oracleCode, httpStatus, oracleRequestId, oracleMessage });
  };

  const events = {
    attempting: ({ domain, spec }) => {
      report.availabilityDomains.push({
        name: domain,
        requestedInstance: spec,
        result: 'CHECKING',
      });
    },

    'no-capacity': markAttempt('NO_CAPACITY'),

    launched: ({ domain, spec, instanceId, oracleRequestId }) => {
      const entry = latestAttempt();
      if (entry) Object.assign(entry, {
        result: 'LAUNCH_ACCEPTED',
        oracleRequestId,
      });

      report.instance = {
        id: instanceId,
        availabilityDomain: domain,
        requestedInstance: spec,
        note: 'Launch accepted; verify lifecycle state in Oracle.',
      };
    },

    existing: ({ instanceId, lifecycleState }) => {
      report.instance = {
        id: instanceId,
        lifecycleState,
        note: 'No additional VM requested.',
      };
    },

    throttled: markAttempt('THROTTLED'),

    failed: markAttempt('ERROR'),
  };

  try {
    const encoded = process.env.OCI_API_KEY_B64?.trim();
    if (!encoded) {
      throw new Error('Missing OCI_API_KEY_B64 environment variable.');
    }

    const pem = Buffer.from(encoded, 'base64').toString('utf8').match(
      /-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA )?PRIVATE KEY-----/
    )?.[0];

    if (!pem) {
      throw new Error('OCI_API_KEY_B64 does not contain a private PEM key.');
    }

    const config = readConfig({
      ...process.env,
      OCI_API_KEY: `${pem}\n`,
    });

    report.region = config.region;

    console.log(
      `Oracle A1 check started in ${config.region}: ` +
      A1_LAUNCH_SPECS.map(({ ocpus, memoryGB }) => `${ocpus} OCPU / ${memoryGB} GB`).join(' -> ') + '. ' +
      `Boot disk: ${primary.bootVolumeGB} GB.`
    );

    const result = await retryOnce(oracleClient(config), config, {
      onEvent: event => events[event.type]?.(event),
      attemptId: context?.awsRequestId || undefined,
      disable: async () => {
        report.schedule = await disableAwsSchedule();
      },
    });

    report.status = result.toUpperCase().replaceAll('-', '_');

    if (result === 'no-capacity') {
      report.message =
        'Oracle confirmed insufficient capacity for all A1 configurations ' +
        'in every availability domain, through capacity reports or launch responses. ' +
        'No instance was created. Future checks depend on the AWS schedule.';
    } else if (result === 'launched') {
      const { ocpus, memoryGB } = report.instance.requestedInstance;
      report.message =
        `Oracle accepted an A1 launch (${ocpus} OCPU / ${memoryGB} GB) ` +
        `in ${report.instance.availabilityDomain}. ` +
        'Check the OCI console to confirm it reaches RUNNING.';
    } else {
      report.message =
        `An A1 instance already exists (${report.instance.lifecycleState}). ` +
        'No additional instance was requested.';
    }

    if ((result === 'launched' || result === 'existing') &&
        !['DISABLED', 'ALREADY_DISABLED'].includes(report.schedule.status)) {
      report.message +=
        ' IMPORTANT: AWS schedule was not confirmed disabled; ' +
        'turn it off manually to stop future checks.';
    }

    console.log(`Oracle A1 final result: ${report.status}. ${report.message}`);
    return report;
  } catch (error) {
    const throttled = error instanceof OracleError && error.status === 429;

    report.status = throttled ? 'THROTTLED' : 'ERROR';

    if (throttled) {
      let noCapacity = 0;
      let unknown = 0;
      for (const { result } of report.availabilityDomains) {
        if (result === 'NO_CAPACITY') noCapacity++;
        else if (result === 'THROTTLED') unknown++;
      }

      report.message =
        `Oracle confirmed NO_CAPACITY for ${noCapacity} configuration(s). ` +
        `${unknown} configuration(s) remain UNKNOWN because Oracle returned HTTP 429. ` +
        'Throttling does not mean capacity is unavailable. ' +
        'No launch was accepted; the next scheduled check can retry.';
    } else {
      report.message = `The check failed: ${error.message}`;
    }

    report.error = {
      type: error.name,
      ...(error instanceof OracleError ? {
        oracleCode: error.code,
        httpStatus: error.status,
        oracleRequestId: error.requestId,
        oracleMessage: error.oracleMessage,
      } : {}),
    };

    if (throttled) {
      console.warn(`Oracle A1 final result: THROTTLED. ${report.message}`);
      return report;
    }

    console.error(`Oracle A1 final result: ERROR. ${error.message}`);
    throw error;
  } finally {
    report.completedAt = new Date().toISOString();
    report.durationMs = Date.now() - started;
    console.log(`ORACLE_CHECK_SUMMARY ${JSON.stringify(report)}`);
  }
};
