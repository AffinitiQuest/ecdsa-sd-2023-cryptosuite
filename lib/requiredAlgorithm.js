/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc. All rights reserved.
 */
import {supportedCurves} from './curves.js';

// the curves of the issuer's (base proof) key: P-256 or P-384
export const requiredAlgorithm = supportedCurves;
