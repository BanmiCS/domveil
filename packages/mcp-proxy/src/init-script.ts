// Browser side, loaded with `--init-script`: runs in every frame before page scripts.
import { isScriptless } from '@domveil/core';
import { protectPage } from './pageProtection.js';

// `frame-script.ts` takes care of the others.
if (!isScriptless()) protectPage();
