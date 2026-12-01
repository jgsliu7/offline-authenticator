// Minimal test reporting: one line per check, a summary, and a non-zero exit code when anything failed.

let passed = 0;
const failures = [];

export function check(name, ok, detail) {
  if (ok) {
    passed += 1;
    console.log('PASS  ' + name);
  } else {
    failures.push(name);
    const shown = detail === undefined ? '' : typeof detail === 'string' ? detail : JSON.stringify(detail);
    console.log('FAIL  ' + name + (shown ? '  -> ' + shown.slice(0, 600) : ''));
  }
  return !!ok;
}

// Wraps a test body so that an unexpected exception is reported as a failure instead of a crash.
export async function guard(label, body) {
  try {
    await body();
  } catch (e) {
    check(label + ': the test run completed without harness errors', false, String((e && e.stack) || e).slice(0, 900));
  }
}

export function finish(label) {
  if (failures.length) {
    console.log(`\n${label}: ${failures.length} FAILED, ${passed} passed`);
    process.exit(1);
  }
  console.log(`\n${label}: ALL PASSED (${passed})`);
  process.exit(0);
}
