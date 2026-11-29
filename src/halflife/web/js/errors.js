// The one place that decides how a failure is worded.
// A failure the person cannot fix gets a calm sentence and a way out. Guidance they can act on stays specific.
// Technical detail goes to the console, never to the screen.

import { ApiError } from './api.js';

/**
 * @typedef {{title: string, body: string, retry: boolean, action?: 'token'}} Described
 */

/**
 * @param {unknown} err
 * @param {string} [what] what was being loaded or done, in the person's words ("the incidents")
 * @returns {Described}
 */
export function describe(err, what = 'this') {
  console.error('[halflife]', what, err);
  if (!(err instanceof ApiError)) {
    return { title: 'Something went wrong here', body: 'The rest of the page still works. Try again in a moment.', retry: true };
  }
  switch (err.kind) {
    case 'network':
    case 'timeout':
      return { title: 'Halflife is not answering', body: `Could not load ${what}. It will retry on its own; nothing is lost.`, retry: true };
    case 'server':
    case 'parse':
      return { title: `Could not load ${what}`, body: 'Halflife had a problem on its side. Try again in a moment.', retry: true };
    case 'not_found':
      return { title: 'This is no longer here', body: 'It may have been cleared when the sandbox was reset.', retry: false };
    case 'auth':
      return { title: 'This needs the operator token', body: 'Enter the token Halflife was started with (HALFLIFE_API_TOKEN), then try again.', retry: false, action: 'token' };
    case 'conflict':
      return { title: 'Already answered', body: 'Someone answered this question before you. Nothing more to do.', retry: false };
    case 'too_large':
      return { title: 'That is too large', body: 'Halflife accepts up to 1 MB per request.', retry: false };
    case 'invalid':
      return { title: 'Halflife could not accept that', body: err.detail || 'Check the values and try again.', retry: false };
  }
}
