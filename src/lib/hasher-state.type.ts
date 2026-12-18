import {WordArray} from "./word-array.class.js";
import {X64WordArray} from "./x64-word-array.class.js";

/**
 * Snapshot of the internal state of a hasher, taken right after a whole number of blocks has been processed.
 * See Hasher.saveState and Hasher.restoreState.
 */
export interface HasherState {
    hash: WordArray | X64WordArray;
    nDataBytes: number;
}
