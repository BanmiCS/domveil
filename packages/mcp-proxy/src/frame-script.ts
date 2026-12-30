// Browser side, for frames that may not run scripts of their own: runs in an isolated world, where callbacks still work.
import { isScriptless } from '@domveil/core';
import { protectPage } from './pageProtection.js';

const world = globalThis as { domveilIsActive?: true };
if (isScriptless() && !world.domveilIsActive) {
  world.domveilIsActive = true;
  protectPage();
}
