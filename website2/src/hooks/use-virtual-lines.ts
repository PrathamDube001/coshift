import { useEffect, useMemo, useState, type RefObject } from "react";

interface VirtualMetrics {
  scrollTop: number;
  height: number;
  width: number;
}

export interface VirtualLineWindow {
  start: number;
  end: number;
  top: number;
  bottom: number;
}

function rowAtOffset(offsets: Float64Array, value: number, count: number): number {
  if (count === 0) return 0;
  if (value <= 0) return 0;
  if (value >= (offsets[count] ?? 0)) return count;

  let low = 0;
  let high = count - 1;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if ((offsets[middle] ?? 0) <= value) low = middle;
    else high = middle - 1;
  }
  return low;
}

/**
 * Returns the slice of rows that intersects the current scroll viewport.
 *
 * Only used for large collections. Small code samples keep the existing
 * complete rendering so selection, copy, and screen-reader behavior are
 * unchanged.
 */
export function useVirtualLines({
  count,
  containerRef,
  enabled,
  rowHeightFor,
  overscan = 12,
}: {
  count: number;
  containerRef: RefObject<HTMLDivElement | null>;
  enabled: boolean;
  rowHeightFor: (index: number, viewportWidth: number) => number;
  overscan?: number;
}): VirtualLineWindow {
  const [metrics, setMetrics] = useState<VirtualMetrics>({
    scrollTop: 0,
    height: 0,
    width: 0,
  });

  useEffect(() => {
    const element = containerRef.current;
    if (!element || !enabled) return;

    const measure = () => {
      setMetrics((current) => {
        const next = {
          scrollTop: element.scrollTop,
          height: element.clientHeight,
          width: element.clientWidth,
        };
        if (
          current.scrollTop === next.scrollTop &&
          current.height === next.height &&
          current.width === next.width
        ) {
          return current;
        }
        return next;
      });
    };

    let frame: number | null = null;
    const schedule = () => {
      if (frame !== null) return;
      if (typeof window.requestAnimationFrame === "function") {
        frame = window.requestAnimationFrame(() => {
          frame = null;
          measure();
        });
      } else {
        measure();
      }
    };

    measure();
    element.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(schedule);
      observer.observe(element);
    }

    return () => {
      element.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
      observer?.disconnect();
      if (frame !== null && typeof window.cancelAnimationFrame === "function") {
        window.cancelAnimationFrame(frame);
      }
    };
  }, [containerRef, count, enabled]);

  const offsets = useMemo(() => {
    const values = new Float64Array(count + 1);
    for (let index = 0; index < count; index += 1) {
      values[index + 1] =
        (values[index] ?? 0) + Math.max(1, rowHeightFor(index, Math.max(1, metrics.width)));
    }
    return values;
  }, [count, metrics.width, rowHeightFor]);

  return useMemo(() => {
    if (!enabled || count === 0) {
      return { start: 0, end: count, top: 0, bottom: 0 };
    }

    const overscanPx = Math.max(240, overscan * 20);
    const start = rowAtOffset(offsets, metrics.scrollTop - overscanPx, count);
    const visibleEnd = rowAtOffset(
      offsets,
      metrics.scrollTop + Math.max(0, metrics.height) + overscanPx,
      count,
    );
    const end = Math.min(count, Math.max(start + overscan * 2, visibleEnd + 1));

    return {
      start,
      end,
      top: offsets[start] ?? 0,
      bottom: (offsets[count] ?? 0) - (offsets[end] ?? 0),
    };
  }, [count, enabled, metrics.height, metrics.scrollTop, offsets, overscan]);
}
