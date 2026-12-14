import { USER_AGENT, TOOL_NAME, EXPLAINER_URL } from '../src/index.js';
it('user agent names the tool, its version and the explainer page', () => {
  expect(USER_AGENT.startsWith(`${TOOL_NAME}/`)).toBe(true);
  expect(USER_AGENT).toContain(`(+${EXPLAINER_URL})`);
});

it('points the explainer at the live check page', () => {
  expect(EXPLAINER_URL).toBe('https://absoftwareservices.com/wordpress-check');
});
