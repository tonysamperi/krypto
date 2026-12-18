import {BufferedBlockAlgorithm} from "./buffered-block-algorithm.class.js";
import {BufferedBlockAlgorithmConfig} from "./buffered-block-algorithm-config.interface.js";
import {WordArray} from "./word-array.class.js";
import {HasherConstructor} from "./hasher-constructor.type.js";
import {HasherHelper} from "./hasher-helper.type.js";
import {HasherState} from "./hasher-state.type.js";
import {X64WordArray} from "./x64-word-array.class.js";

export abstract class Hasher extends BufferedBlockAlgorithm {

    protected abstract _hash: WordArray | X64WordArray;

    /**
     * Initializes a newly created hasher.
     *
     * @param cfg (Optional) The configuration options to use for this hash computation.
     *
     * @example
     *
     *     let hasher = CryptoJS.algo.SHA256.create();
     */
    constructor(cfg?: BufferedBlockAlgorithmConfig) {
        // Apply config defaults
        super(Object.assign({
            blockSize: 512 / 32
        }, cfg));

        // Set initial values
        this.reset();
    }

    /**
     * Creates a shortcut function to the object interface of a hasher.
     *
     * @param hasher The hasher to create a helper for.
     *
     * @return The shortcut function.
     *
     * @example
     *
     *     const SHA256 = Hasher._createHelper(SHA256);
     */
    // eslint-disable-next-line @typescript-eslint/naming-convention
    static _createHelper<T extends Hasher = Hasher>(hasher: HasherConstructor<T>): HasherHelper {
        function helper(message: WordArray | string, cfg?: BufferedBlockAlgorithmConfig): WordArray {
            const hasherInstance: T = new hasher(cfg);

            return hasherInstance.finalize(message);
        }

        return helper;
    }

    protected abstract _doFinalize(): WordArray;

    /**
     * Finalizes the hash computation.
     * Note that the finalize operation is effectively a destructive, read-once operation.
     *
     * @param messageUpdate (Optional) A final message update.
     *
     * @return The hash.
     *
     * @example
     *
     *     let hash = hasher.finalize();
     *     let hash = hasher.finalize('message');
     *     let hash = hasher.finalize(wordArray);
     */
    finalize(messageUpdate?: WordArray | string): WordArray {
        // Final message update
        if (messageUpdate) {
            this._append(messageUpdate);
        }

        // Perform concrete-hasher logic
        return this._doFinalize();
    }

    /**
     * Restores a state previously taken with saveState, discarding any buffered data.
     * The snapshot is cloned, so it can be restored any number of times.
     *
     * @param state The snapshot to restore.
     *
     * @example
     *
     *     hasher.restoreState(state);
     */
    restoreState(state: HasherState): void {
        this._data = new WordArray();
        this._nDataBytes = state.nDataBytes;
        this._hash = state.hash.clone();
    }

    /**
     * Takes a snapshot of the internal state, to be restored later with restoreState.
     * It must be called when no partial block is buffered (e.g. right after updating with whole blocks),
     * otherwise the buffered data is not part of the snapshot.
     *
     * @return The snapshot.
     *
     * @example
     *
     *     const state = hasher.update(wholeBlock).saveState();
     */
    saveState(): HasherState {
        return {
            hash: this._hash.clone(),
            nDataBytes: this._nDataBytes
        };
    }

    /**
     * Updates this hasher with a message.
     *
     * @param messageUpdate The message to append.
     *
     * @return This hasher.
     *
     * @example
     *
     *     hasher.update('message');
     *     hasher.update(wordArray);
     */
    update(messageUpdate: WordArray | string): Hasher {
        // Append
        this._append(messageUpdate);

        // Update the hash
        this._process();

        // Chainable
        return this;
    }

}

