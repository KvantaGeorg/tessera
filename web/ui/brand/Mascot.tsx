"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

/* The Tessera mascot, drawn from its pixel grid so the eyes can move.
   It follows the pointer, blinks, squints when poked and talks in a speech bubble. */

const GRID = [
  "........................................",
  "........................................",
  ".........O....................O.........",
  "........OAO..................OAO........",
  ".......OAAaO................OAAaO.......",
  ".......OAAAO................OAaaO.......",
  "........OAAaO..............OAAaO........",
  "........OAAAO..............OAaaO........",
  ".........OAAaO..OOOOOOOO..OAAaO.........",
  ".........OAAaOOOHHHHHHHHOOOAaaO.........",
  "..........OaaOHHHBBBBBBBBHOaaO..........",
  "...........OHDHBBBBBBBBBBBBHO...........",
  "..........OHHBWWWBBBBBBBWWWBBO..........",
  ".........OHDBWWWWWBBBBBWWWWWBDO.........",
  ".........OHBWWWWWWWBBBWWWWWWWBO.........",
  "........OHHBWWWWOOWBBBWWWWOOWBDO........",
  "........OHBBWWWOOOWBBBWWWOOOWBBO........",
  ".......OHHBBBWWOOOBBBBBWWOOOBBBDO.......",
  ".......OHBBBBBWWWBBBBBBBWWWBBBBDO.......",
  ".......OHBBBBBBBBBBBBBBBBBBBBBBDO.......",
  ".......OHBBBBBBBBBBBBBBBBBBBBBBBO.......",
  "......OHHBCCBBBOBBBBBBBBBOBBBCCBBO......",
  ".....OHHBBCCBBBBOOOOOOOOOBBBBCCBBBO.....",
  "....OHHBBBBBBBBBBWTTTTTWBBBBBBBBBBBO....",
  "...OHHDBBBBBBBLLLLTTTTTLLLBBBBBDBBBBO...",
  "..OHHDDOBBBBBBLLllllllllLLBBBBDDOBBDDO..",
  "...ODDO.OBBBBLLLLLLLLLLLLLLBBBDO.ODDO...",
  "....OO..OHBBBLLLLLLLLLLLLLLBBBDO..OO....",
  "........OHBBBLLllllllllllLLBBDDO........",
  ".........OBBBLLLLLLLLLLLLLLBDDO.........",
  "..........OBBBLLLLLLLLLLLLBDDOOOOO......",
  "...........OBBLLllllllllLLBDOOHHHHOOOOO.",
  "...........OHBBLLLLLLLLLLBBDOHHBBBBHHHDO",
  "...........OHBBBLLLLLLLLBBBDOHBBBBBBBDDO",
  "...........OHBBBDOOOOOOBBBBDOHBBBBBBBDO.",
  "...........OHBBBDO....OHBBBDOHBBBDBDDDO.",
  "...........OHBBBDO....OHBBBDOODDDDODOO..",
  "...........OWBWBWO....OHWBWDO.OOOO.O....",
  "...........OHBBDDO....OHBBDDO...........",
  "............ODDDO......ODDDO............",
];

const COLORS: Record<string, string> = {
  O: "#1B1B3A",
  A: "#B6FF1A",
  a: "#92CC15",
  H: "#FF8BB9",
  B: "#FF3E8A",
  D: "#C7306C",
  W: "#FFFFFF",
  C: "#FF8FA3",
  T: "#FF5D73",
  L: "#FFFFFF",
  l: "#FFC9DE",
};

export type MascotMood = "idle" | "happy" | "worried";
type Eyes = "open" | "blink" | "squint" | "happy" | "worried";

// Each eye is a 7x7 block; x and y below are counted from its top-left pixel.
const EYE_TOP = 12;
const EYE_SIZE = 7;
const EYE_LEFT = [12, 22];
const PUPIL: [number, number][] = [[4, 3], [5, 3], [3, 4], [4, 4], [5, 4], [3, 5], [4, 5], [5, 5]];
const SHAPES: Record<"blink" | "squint" | "happy", [number, number][]> = {
  blink: [[1, 4], [2, 4], [3, 4], [4, 4], [5, 4]],
  // ">" on the left eye; the right eye is mirrored into "<".
  squint: [[1, 1], [2, 1], [3, 2], [4, 2], [5, 3], [3, 4], [4, 4], [1, 5], [2, 5]],
  happy: [[3, 2], [2, 3], [4, 3], [1, 4], [5, 4]],
};

function paint(eyes: Eyes, lookX: number, lookY: number): string[][] {
  const cells = GRID.map((row) => row.split(""));
  EYE_LEFT.forEach((left, eyeIndex) => {
    const inEye = (x: number, y: number) => x >= 0 && x < EYE_SIZE && y >= 0 && y < EYE_SIZE;
    const at = (x: number, y: number) => cells[EYE_TOP + y][left + x];
    const set = (x: number, y: number, value: string) => {
      cells[EYE_TOP + y][left + x] = value;
    };
    // Remove the drawn pupil, leaving a white eye.
    for (const [x, y] of PUPIL) set(x, y, "W");

    if (eyes === "open" || eyes === "worried") {
      // Worried eyes look up with small pupils.
      const pupil = eyes === "worried" ? PUPIL.filter(([, y]) => y < 5) : PUPIL;
      const dy = eyes === "worried" ? -1 : lookY;
      for (const [x, y] of pupil) {
        const nx = x + lookX;
        const ny = y + dy;
        if (inEye(nx, ny) && at(nx, ny) === "W") set(nx, ny, "O");
      }
      return;
    }
    // Closed eyes: cover the white with body colour, then draw the line shape.
    for (let y = 0; y < EYE_SIZE; y += 1) {
      for (let x = 0; x < EYE_SIZE; x += 1) {
        if (at(x, y) === "W") set(x, y, "B");
      }
    }
    for (const [x, y] of SHAPES[eyes]) {
      const nx = eyeIndex === 1 && eyes === "squint" ? EYE_SIZE - 1 - x : x;
      set(nx, y, "O");
    }
  });
  return cells;
}

function rects(cells: string[][]): { x: number; y: number; w: number; fill: string }[] {
  const out: { x: number; y: number; w: number; fill: string }[] = [];
  cells.forEach((row, y) => {
    let x = 0;
    while (x < row.length) {
      const fill = COLORS[row[x]];
      let end = x + 1;
      while (end < row.length && COLORS[row[end]] === fill) end += 1;
      if (fill) out.push({ x, y, w: end - x, fill });
      x = end;
    }
  });
  return out;
}

const POKED = ["Hey!", "That tickles.", "I am working here.", "Okay, okay. One more."];

export function Mascot({
  size = 160,
  mood = "idle",
  lines,
  children,
  bubble = "right",
  bob = false,
  className = "",
}: {
  /** Width in pixels. */
  size?: number;
  mood?: MascotMood;
  /** Things it says, one per click, after what it is saying now. */
  lines?: string[];
  /** What it says until it is clicked. */
  children?: ReactNode;
  bubble?: "right" | "top" | "none";
  bob?: boolean;
  className?: string;
}) {
  const [eyes, setEyes] = useState<Eyes | null>(null);
  const [look, setLook] = useState<[number, number]>([0, 0]);
  const [said, setSaid] = useState<string | null>(null);
  const [poke, setPoke] = useState(0);
  const clicks = useRef(0);
  const box = useRef<HTMLButtonElement>(null);
  const timers = useRef<number[]>([]);

  useEffect(() => {
    const pending = timers.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) return;
    // Blink now and then.
    const blink = window.setInterval(() => {
      setEyes((current) => current ?? "blink");
      pending.push(window.setTimeout(() => setEyes((current) => (current === "blink" ? null : current)), 160));
    }, 3600);
    // Follow the pointer with the pupils.
    let frame = 0;
    function follow(event: PointerEvent) {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const rect = box.current?.getBoundingClientRect();
        if (!rect) return;
        const dx = event.clientX - (rect.left + rect.width / 2);
        const dy = event.clientY - (rect.top + rect.height * 0.4);
        const x = dx < -rect.width ? -2 : dx < -rect.width / 4 ? -1 : dx > rect.width / 2 ? 1 : 0;
        const y = dy < -rect.height / 3 ? -1 : 0;
        setLook((current) => (current[0] === x && current[1] === y ? current : [x, y]));
      });
    }
    window.addEventListener("pointermove", follow, { passive: true });
    return () => {
      window.clearInterval(blink);
      cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", follow);
      pending.forEach((timer) => window.clearTimeout(timer));
    };
  }, []);

  function onPoke() {
    const pool = lines?.length ? lines : POKED;
    setSaid(pool[clicks.current % pool.length]);
    clicks.current += 1;
    setPoke((count) => count + 1);
    setEyes("squint");
    timers.current.push(window.setTimeout(() => setEyes(null), 700));
  }

  const resting: Eyes = mood === "happy" ? "happy" : mood === "worried" ? "worried" : "open";
  const shown = eyes ?? resting;
  const pixels = useMemo(() => rects(paint(shown, look[0], look[1])), [shown, look]);
  const speech = said ?? children;

  return (
    <div className={`tg-mascot-wrap ${bubble === "top" ? "tg-mascot-top" : ""} ${className}`}>
      <button
        ref={box}
        type="button"
        onClick={onPoke}
        aria-label="Tessera mascot. Click to hear more."
        className={`tg-mascot-btn ${bob ? "tg-bob" : ""}`}
        style={{ width: size }}
      >
        <svg
          key={poke}
          viewBox="-2 -2 44 44"
          shapeRendering="crispEdges"
          aria-hidden="true"
          className={poke ? "tg-boing" : undefined}
        >
          {pixels.map((pixel) => (
            <rect key={`${pixel.x}-${pixel.y}`} x={pixel.x} y={pixel.y} width={pixel.w} height={1.03} fill={pixel.fill} />
          ))}
        </svg>
      </button>
      {bubble !== "none" && speech ? (
        <div key={said ?? "first"} className="tg-bubble" aria-live="polite">
          {speech}
        </div>
      ) : null}
    </div>
  );
}
