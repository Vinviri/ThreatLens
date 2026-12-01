// One replay state for the whole dashboard (approach A). It lives above the tabs, so
// switching views or opening the drawer never resets or stops the replay (brief §15).

import { createContext, useContext, useEffect, useMemo, useReducer, type ReactNode } from "react";
import type { AnalysisOutput } from "../../utils/analysisTypes";
import {
  TICK_INTERVAL_MS,
  bucketCountFor,
  buildReplayIndex,
  clockReducer,
  initialClock,
  snapshotAt,
  spineData,
  type ClockState,
  type ReplayIndex,
  type ReplaySnapshot,
  type Speed,
  type SpineData,
} from "./replayModel";

export interface ReplayContextValue {
  clock: ClockState;
  snapshot: ReplaySnapshot;
  index: ReplayIndex;
  spine: SpineData;
  play: () => void;
  pause: () => void;
  reset: () => void;
  seek: (t: number) => void;
  setSpeed: (speed: Speed) => void;
}

const ReplayContext = createContext<ReplayContextValue | null>(null);

interface ReplayProviderProps {
  analysis: AnalysisOutput;
  /** Start at this time instead of the end (tests; later, deep links). */
  initialTime?: number;
  children: ReactNode;
}

export function ReplayProvider({ analysis, initialTime, children }: ReplayProviderProps) {
  const index = useMemo(() => buildReplayIndex(analysis), [analysis]);
  const spine = useMemo(() => spineData(index, bucketCountFor(index.range)), [index]);
  const [clock, dispatch] = useReducer(clockReducer, index.range, (range) => {
    const clock = initialClock(range);
    return initialTime === undefined ? clock : clockReducer(clock, { type: "seek", t: initialTime });
  });

  useEffect(() => {
    if (!clock.playing) return;
    const timer = window.setInterval(() => dispatch({ type: "tick" }), TICK_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [clock.playing]);

  const snapshot = useMemo(() => snapshotAt(index, clock.t), [index, clock.t]);

  const value = useMemo<ReplayContextValue>(
    () => ({
      clock,
      snapshot,
      index,
      spine,
      play: () => dispatch({ type: "play" }),
      pause: () => dispatch({ type: "pause" }),
      reset: () => dispatch({ type: "reset" }),
      seek: (t: number) => dispatch({ type: "seek", t }),
      setSpeed: (speed: Speed) => dispatch({ type: "speed", speed }),
    }),
    [clock, snapshot, index, spine],
  );

  return <ReplayContext.Provider value={value}>{children}</ReplayContext.Provider>;
}

export function useReplay(): ReplayContextValue {
  const value = useContext(ReplayContext);
  if (value === null) throw new Error("useReplay must be used inside a ReplayProvider");
  return value;
}
