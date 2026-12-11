import type { DriveStep } from 'driver.js';
import { guidedPathSteps, modeSwitchStep, startLabTour, tourButtonStep } from './shell/labTour.ts';
import type { LabMode } from './shell/guidedTypes.ts';
import { DEVSECOPS_MISSIONS } from './devsecopsMissions.ts';

export const TOUR_STORAGE_KEY = 'devsecops-supply-chain.tour.seen';

const intro: DriveStep = {
  popover: {
    title: 'Lab orientation: secure releases',
    description:
      'You are the AppSec and GRC engineer at FinCore. You will stop risky pull requests at the gate, then keep compliance evidence honest when cloud settings drift.'
  }
};

function stepsFor(mode: LabMode): DriveStep[] {
  const n = DEVSECOPS_MISSIONS.length;
  if (mode === 'guided') return [intro, modeSwitchStep(n), ...guidedPathSteps(n), tourButtonStep];
  return [
    intro,
    modeSwitchStep(n),
    { element: '#tour-missions', popover: { title: 'Missions', description: 'Four compact cards. Click one to see its steps. Progress stays ticked once earned.' } },
    { element: '.devsec-persona-tabs', popover: { title: 'Jordan and Rohan', description: 'Jordan opens pull requests. Rohan changes cloud settings in the Config Console.' } },
    { element: '.xray-drawer', popover: { title: 'X-Ray telemetry', description: 'Open this drawer to inspect the live HTTP spans behind every action.' } },
    tourButtonStep
  ];
}

export function startDevsecopsTour(mode: LabMode): void {
  startLabTour(TOUR_STORAGE_KEY, stepsFor(mode));
}
