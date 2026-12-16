/**
 * Imported FIRST by harness.ts (ES imports evaluate in order), so the variables
 * are set before any store or route module is loaded.
 *
 * - HAP_PROFILE_SOURCES: an unparseable source — no network fetch of the public
 *   profile index; profiles resolve from the test profile source (src/test/profile-fixtures.ts).
 */
process.env.HAP_PROFILE_SOURCES = JSON.stringify([{ name: 'none', url: 'none' }]);

export {};
