import { WORLD_LANDMASSES } from "./world-land-data";

export interface GlobeNode {
  id: string;
  lat: number;
  lon: number;
  label: string;
  sub: string;
  color: string;
  kind: "user" | "w365" | "citrix" | "host" | "edge";
}

export interface GlobeArc {
  id: string;
  routeGroup: "w365" | "citrix" | "host" | "edge";
  from: GlobeNode;
  to: GlobeNode;
  color: string;
  glow: string;
  altitude: number;
}

export interface GlobeSceneData {
  nodes: GlobeNode[];
  arcs: GlobeArc[];
  hasLiveData: boolean;
}

export interface GlobeCallbacks {
  onNodeSelect?: (node: GlobeNode | null) => void;
}

const STARS = Array.from({ length: 54 }, (_, i) => ({
  x: ((i * 73 + 17) % 100) / 100,
  y: ((i * 41 + 11) % 100) / 100,
  r: i % 3 === 0 ? 1.25 : 0.75,
  a: 0.16 + (i % 5) * 0.08,
}));

function toRad(deg: number): number {
  return (deg * Math.PI) / 180;
}

function interpolateGreatCircle(
  a: { lat: number; lon: number },
  b: { lat: number; lon: number },
  t: number,
): { lat: number; lon: number } {
  const lat1 = toRad(a.lat);
  const lon1 = toRad(a.lon);
  const lat2 = toRad(b.lat);
  const lon2 = toRad(b.lon);
  const x1 = Math.cos(lat1) * Math.cos(lon1);
  const y1 = Math.cos(lat1) * Math.sin(lon1);
  const z1 = Math.sin(lat1);
  const x2 = Math.cos(lat2) * Math.cos(lon2);
  const y2 = Math.cos(lat2) * Math.sin(lon2);
  const z2 = Math.sin(lat2);
  const dot = Math.max(-1, Math.min(1, x1 * x2 + y1 * y2 + z1 * z2));
  const omega = Math.acos(dot);
  if (omega < 0.0001) return { lat: a.lat, lon: a.lon };
  const sinO = Math.sin(omega);
  const w1 = Math.sin((1 - t) * omega) / sinO;
  const w2 = Math.sin(t * omega) / sinO;
  const x = w1 * x1 + w2 * x2;
  const y = w1 * y1 + w2 * y2;
  const z = w1 * z1 + w2 * z2;
  return {
    lat: (Math.atan2(z, Math.sqrt(x * x + y * y)) * 180) / Math.PI,
    lon: (Math.atan2(y, x) * 180) / Math.PI,
  };
}

export class GlobeController {
  private viewport: HTMLElement | null = null;
  private canvas: HTMLCanvasElement | null = null;
  private tooltipEl: HTMLElement | null = null;
  private tooltipTitleEl: HTMLElement | null = null;
  private tooltipSubEl: HTMLElement | null = null;
  private tooltipDotEl: HTMLElement | null = null;
  private ro: ResizeObserver | null = null;
  private rafId: number | null = null;

  private scene: GlobeSceneData = { nodes: [], arcs: [], hasLiveData: false };
  private routeFilter: "all" | "w365" | "citrix" | "host" = "all";
  private activeNodeId: string | null = null;
  private callbacks: GlobeCallbacks = {};

  private rotLon = -92;
  private rotLat = 35;
  private targetLon = -92;
  private targetLat = 35;
  private defaultLon = -92;
  private defaultLat = 35;
  private zoom = 1.15;
  private targetZoom = 1.15;
  private defaultZoom = 1.15;

  private isDragging = false;
  private dragMoved = false;
  private lastX = 0;
  private lastY = 0;
  private width = 0;
  private height = 0;
  private dpr = 1;
  private animTime = 0;
  private userInteracted = false;
  private reducedMotion = false;
  private projectedPins: Array<{ node: GlobeNode; x: number; y: number }> = [];

  private boundPointerDown: (e: PointerEvent) => void;
  private boundPointerMove: (e: PointerEvent) => void;
  private boundPointerUp: (e: PointerEvent) => void;
  private boundWheel: (e: WheelEvent) => void;

  constructor(callbacks?: GlobeCallbacks) {
    if (callbacks) this.callbacks = callbacks;
    this.reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    this.boundPointerDown = (e) => this.onPointerDown(e);
    this.boundPointerMove = (e) => this.onPointerMove(e);
    this.boundPointerUp = (e) => this.onPointerUp(e);
    this.boundWheel = (e) => this.onWheel(e);
  }

  public mount(viewport: HTMLElement): void {
    if (this.viewport === viewport && this.canvas) {
      this.resize();
      this.draw();
      return;
    }

    this.detachDom();
    this.viewport = viewport;
    this.canvas = viewport.querySelector<HTMLCanvasElement>("#globe-canvas");
    this.tooltipEl = viewport.querySelector<HTMLElement>("#globe-tooltip");
    this.tooltipTitleEl = viewport.querySelector<HTMLElement>("#globe-tooltip-title");
    this.tooltipSubEl = viewport.querySelector<HTMLElement>("#globe-tooltip-sub");
    this.tooltipDotEl = viewport.querySelector<HTMLElement>("#globe-tooltip-dot");

    if (!this.canvas) return;

    viewport.addEventListener("pointerdown", this.boundPointerDown);
    viewport.addEventListener("pointermove", this.boundPointerMove);
    viewport.addEventListener("pointerup", this.boundPointerUp);
    viewport.addEventListener("pointercancel", this.boundPointerUp);
    viewport.addEventListener("wheel", this.boundWheel, { passive: false });

    if (typeof ResizeObserver !== "undefined") {
      this.ro = new ResizeObserver(() => {
        this.resize();
        this.draw();
      });
      this.ro.observe(viewport);
    }

    this.resize();
    this.draw();
    this.startLoop();
  }

  public updateScene(scene: GlobeSceneData, opts?: { refitCamera?: boolean }): void {
    const prevLive = this.scene.hasLiveData;
    const prevNodeCount = this.scene.nodes.length;
    this.scene = scene;

    if (
      opts?.refitCamera ||
      (!prevLive && scene.hasLiveData) ||
      (scene.nodes.length !== prevNodeCount && !this.userInteracted)
    ) {
      this.computeAutoCamera();
      this.userInteracted = false;
    }

    if (!this.activeNodeId || !scene.nodes.some((n) => n.id === this.activeNodeId)) {
      const preferred =
        scene.nodes.find((n) => n.kind === "w365") ??
        scene.nodes.find((n) => n.kind === "citrix") ??
        scene.nodes.find((n) => n.kind === "user") ??
        null;
      this.activeNodeId = preferred?.id ?? null;
    }

    this.draw();
  }

  public setRouteFilter(filter: "all" | "w365" | "citrix" | "host"): void {
    this.routeFilter = filter;
    if (filter !== "all") {
      const targetNode = this.scene.nodes.find((n) => n.kind === filter);
      if (targetNode) {
        this.focusNode(targetNode.id);
        return;
      }
    }
    this.draw();
  }

  public focusNode(nodeId: string): void {
    const node = this.scene.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    this.activeNodeId = node.id;
    this.targetLon = node.lon;
    this.targetLat = Math.max(-55, Math.min(72, node.lat));
    this.targetZoom = Math.max(this.targetZoom, Math.min(2.2, this.defaultZoom + 0.15));
    this.userInteracted = true;
    this.draw();
  }

  public zoomBy(delta: number): void {
    this.targetZoom = Math.max(0.85, Math.min(3.4, this.targetZoom + delta));
    this.userInteracted = true;
    this.draw();
  }

  public resetView(): void {
    this.computeAutoCamera();
    this.userInteracted = false;
    this.draw();
  }

  public destroy(): void {
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    this.detachDom();
  }

  private detachDom(): void {
    if (this.viewport) {
      this.viewport.removeEventListener("pointerdown", this.boundPointerDown);
      this.viewport.removeEventListener("pointermove", this.boundPointerMove);
      this.viewport.removeEventListener("pointerup", this.boundPointerUp);
      this.viewport.removeEventListener("pointercancel", this.boundPointerUp);
      this.viewport.removeEventListener("wheel", this.boundWheel);
    }
    if (this.ro) {
      this.ro.disconnect();
      this.ro = null;
    }
    this.viewport = null;
    this.canvas = null;
    this.tooltipEl = null;
    this.tooltipTitleEl = null;
    this.tooltipSubEl = null;
    this.tooltipDotEl = null;
  }

  private computeAutoCamera(): void {
    if (this.scene.nodes.length === 0) {
      this.defaultLon = -88;
      this.defaultLat = 34;
      this.defaultZoom = 1.08;
      this.targetLon = this.defaultLon;
      this.targetLat = this.defaultLat;
      this.targetZoom = this.defaultZoom;
      return;
    }

    // Spherical average for proper antimeridian-safe camera centering
    let sx = 0;
    let sy = 0;
    let sz = 0;
    for (const n of this.scene.nodes) {
      const latR = toRad(n.lat);
      const lonR = toRad(n.lon);
      sx += Math.cos(latR) * Math.cos(lonR);
      sy += Math.cos(latR) * Math.sin(lonR);
      sz += Math.sin(latR);
    }
    const avgLon = (Math.atan2(sy, sx) * 180) / Math.PI;
    const avgLat = (Math.atan2(sz, Math.sqrt(sx * sx + sy * sy)) * 180) / Math.PI;

    let maxSpanDeg = 0;
    for (const n of this.scene.nodes) {
      const dLat = Math.abs(n.lat - avgLat);
      let dLon = Math.abs(n.lon - avgLon);
      if (dLon > 180) dLon = 360 - dLon;
      maxSpanDeg = Math.max(maxSpanDeg, Math.hypot(dLat, dLon * Math.cos(toRad(avgLat))));
    }

    // Zoom closer for regional hops while keeping globe curvature & all route arcs cleanly framed
    let autoZoom = 1.15;
    if (maxSpanDeg < 6) autoZoom = 1.85;
    else if (maxSpanDeg < 14) autoZoom = 1.5;
    else if (maxSpanDeg < 26) autoZoom = 1.32;
    else if (maxSpanDeg < 48) autoZoom = 1.16;
    else autoZoom = 1.02;

    this.defaultLon = avgLon;
    this.defaultLat = Math.max(-55, Math.min(68, avgLat));
    this.defaultZoom = autoZoom;
    this.targetLon = this.defaultLon;
    this.targetLat = this.defaultLat;
    this.targetZoom = this.defaultZoom;
  }

  private resize(): void {
    if (!this.viewport || !this.canvas) return;
    const rect = this.viewport.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    this.width = rect.width;
    this.height = rect.height;
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.canvas.width = Math.round(this.width * this.dpr);
    this.canvas.height = Math.round(this.height * this.dpr);
  }

  private project(lat: number, lon: number, r: number, cx: number, cy: number, alt = 0) {
    const phi = toRad(lat);
    const lam = toRad(lon - this.rotLon);
    const phi0 = toRad(this.rotLat);

    const cosPhi = Math.cos(phi);
    const sinPhi = Math.sin(phi);
    const cosPhi0 = Math.cos(phi0);
    const sinPhi0 = Math.sin(phi0);
    const cosLam = Math.cos(lam);
    const sinLam = Math.sin(lam);

    const z = sinPhi0 * sinPhi + cosPhi0 * cosPhi * cosLam;
    const scale = r * (1 + alt);
    const x = cx + scale * cosPhi * sinLam;
    const y = cy - scale * (cosPhi0 * sinPhi - sinPhi0 * cosPhi * cosLam);
    return { x, y, z };
  }

  private startLoop(): void {
    if (this.rafId !== null) return;
    const step = () => {
      if (!this.canvas || !this.viewport) {
        this.rafId = null;
        return;
      }

      if (!this.isDragging && !this.reducedMotion) {
        // Idle ambient rotation when awaiting scan; subtle stillness once live route is framed
        if (!this.scene.hasLiveData) {
          this.targetLon += 0.14;
        }
      }

      // Shortest-angle longitude interpolation
      let dLon = this.targetLon - this.rotLon;
      while (dLon > 180) dLon -= 360;
      while (dLon < -180) dLon += 360;
      this.rotLon += dLon * 0.1;
      this.rotLat += (this.targetLat - this.rotLat) * 0.1;
      this.zoom += (this.targetZoom - this.zoom) * 0.12;
      this.animTime += 0.016;

      this.draw();
      this.rafId = requestAnimationFrame(step);
    };
    this.rafId = requestAnimationFrame(step);
  }

  private draw(): void {
    if (!this.canvas || !this.width || !this.height) return;
    const ctx = this.canvas.getContext("2d");
    if (!ctx) return;

    const w = this.width;
    const h = this.height;
    ctx.save();
    ctx.scale(this.dpr, this.dpr);
    ctx.clearRect(0, 0, w, h);

    // Subtle background starfield
    for (const s of STARS) {
      ctx.fillStyle = `rgba(203, 213, 225, ${s.a})`;
      ctx.beginPath();
      ctx.arc(s.x * w, s.y * h, s.r, 0, Math.PI * 2);
      ctx.fill();
    }

    const cx = w * 0.5;
    const cy = h * 0.52;
    const r = Math.min(w, h) * 0.42 * this.zoom;

    // Atmospheric halo rim
    const rim = ctx.createRadialGradient(
      cx - r * 0.25,
      cy - r * 0.25,
      r * 0.72,
      cx,
      cy,
      r * 1.15,
    );
    rim.addColorStop(0, "rgba(16, 185, 129, 0)");
    rim.addColorStop(0.84, "rgba(59, 130, 246, 0.15)");
    rim.addColorStop(1, "rgba(59, 130, 246, 0)");
    ctx.fillStyle = rim;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 1.15, 0, Math.PI * 2);
    ctx.fill();

    // Globe ocean sphere body
    const sphereGrad = ctx.createRadialGradient(cx - r * 0.35, cy - r * 0.35, r * 0.08, cx, cy, r);
    sphereGrad.addColorStop(0, "#172542");
    sphereGrad.addColorStop(0.66, "#0f172a");
    sphereGrad.addColorStop(1, "#080d1a");
    ctx.fillStyle = sphereGrad;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.fill();

    // Clip to sphere for graticule and landmasses
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.clip();

    // Graticule grid
    ctx.strokeStyle = "rgba(148, 163, 184, 0.085)";
    ctx.lineWidth = 0.8;
    for (let lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath();
      let started = false;
      for (let lon = -180; lon <= 180; lon += 6) {
        const p = this.project(lat, lon, r, cx, cy);
        if (p.z > 0) {
          if (!started) {
            ctx.moveTo(p.x, p.y);
            started = true;
          } else {
            ctx.lineTo(p.x, p.y);
          }
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }
    for (let lon = -180; lon < 180; lon += 30) {
      ctx.beginPath();
      let started = false;
      for (let lat = -84; lat <= 84; lat += 6) {
        const p = this.project(lat, lon, r, cx, cy);
        if (p.z > 0) {
          if (!started) {
            ctx.moveTo(p.x, p.y);
            started = true;
          } else {
            ctx.lineTo(p.x, p.y);
          }
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }

    // Bundled crisp world continents
    ctx.fillStyle = "#1e293b";
    ctx.strokeStyle = "#475569";
    ctx.lineWidth = 1;
    for (const poly of WORLD_LANDMASSES) {
      let visibleCount = 0;
      const pts: Array<{ x: number; y: number; z: number }> = [];
      for (const [lon, lat] of poly) {
        const p = this.project(lat, lon, r, cx, cy);
        pts.push(p);
        if (p.z > 0) visibleCount++;
      }
      if (visibleCount < 2) continue;

      ctx.beginPath();
      let started = false;
      for (const p of pts) {
        if (p.z > -0.18) {
          if (!started) {
            ctx.moveTo(p.x, p.y);
            started = true;
          } else {
            ctx.lineTo(p.x, p.y);
          }
        }
      }
      if (started) {
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
      }
    }
    ctx.restore();

    // Sphere crisp edge ring
    ctx.strokeStyle = "rgba(96, 165, 250, 0.28)";
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.stroke();

    // Elevated 3D Geodesic Arcs
    for (const arc of this.scene.arcs) {
      const isVisible =
        this.routeFilter === "all" ||
        this.routeFilter === arc.routeGroup ||
        (this.routeFilter === "host" && arc.routeGroup === "host");
      const alpha = isVisible ? 1 : 0.16;
      const steps = 42;

      ctx.save();
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = arc.color;
      ctx.lineWidth = isVisible ? 2.4 : 1.1;
      ctx.shadowColor = arc.glow;
      ctx.shadowBlur = isVisible ? 10 : 0;

      ctx.beginPath();
      let started = false;
      for (let i = 0; i <= steps; i++) {
        const t = i / steps;
        const pt = interpolateGreatCircle(arc.from, arc.to, t);
        const alt = Math.sin(Math.PI * t) * arc.altitude;
        const p = this.project(pt.lat, pt.lon, r, cx, cy, alt);
        if (p.z > -0.08) {
          if (!started) {
            ctx.moveTo(p.x, p.y);
            started = true;
          } else {
            ctx.lineTo(p.x, p.y);
          }
        } else {
          started = false;
        }
      }
      ctx.stroke();

      // Animated traveling signal pulse along active arcs
      if (isVisible && !this.reducedMotion) {
        const offset = arc.routeGroup === "citrix" ? 0.33 : arc.routeGroup === "host" ? 0.66 : 0;
        const pulseT = (this.animTime * 0.42 + offset) % 1;
        const pt = interpolateGreatCircle(arc.from, arc.to, pulseT);
        const alt = Math.sin(Math.PI * pulseT) * arc.altitude;
        const p = this.project(pt.lat, pt.lon, r, cx, cy, alt);
        if (p.z > 0) {
          ctx.fillStyle = "#ffffff";
          ctx.shadowColor = arc.color;
          ctx.shadowBlur = 8;
          ctx.beginPath();
          ctx.arc(p.x, p.y, 2.8, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.restore();
    }

    // Beacon Pins + Hit Testing Buffer
    this.projectedPins = [];
    const pulse = this.reducedMotion ? 0.5 : Math.sin(this.animTime * 3.1) * 0.5 + 0.5;
    let activePinPos: { node: GlobeNode; x: number; y: number } | null = null;

    for (const node of this.scene.nodes) {
      const p = this.project(node.lat, node.lon, r, cx, cy, 0.01);
      if (p.z <= 0) continue;

      this.projectedPins.push({ node, x: p.x, y: p.y });
      const isSelected = node.id === this.activeNodeId;
      if (isSelected) {
        activePinPos = { node, x: p.x, y: p.y };
      }

      // Outer pulse ring
      ctx.save();
      ctx.strokeStyle = node.color;
      ctx.globalAlpha = isSelected ? 0.62 - pulse * 0.35 : 0.28;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(p.x, p.y, (isSelected ? 7.5 : 5) + pulse * 5.5, 0, Math.PI * 2);
      ctx.stroke();

      // Pin core
      ctx.globalAlpha = 1;
      ctx.fillStyle = node.color;
      ctx.beginPath();
      ctx.arc(p.x, p.y, isSelected ? 4.8 : 3.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 1.5;
      ctx.stroke();

      // Short pin badge on globe for non-active nodes, avoiding collisions with neighboring pins
      if (!isSelected && this.scene.nodes.length <= 6) {
        const hasCloseNeighborRight = this.projectedPins.some(
          (other) =>
            other.node.id !== node.id &&
            Math.abs(other.y - p.y) < 18 &&
            other.x > p.x &&
            other.x - p.x < 90,
        );
        if (!hasCloseNeighborRight) {
          ctx.font = '600 10px "JetBrains Mono", monospace';
          const shortTag = node.label.split("·")[0].trim().slice(0, 14);
          const tw = ctx.measureText(shortTag).width;
          ctx.fillStyle = "rgba(15, 23, 42, 0.76)";
          ctx.fillRect(p.x + 8, p.y - 8, tw + 8, 16);
          ctx.fillStyle = "#e2e8f0";
          ctx.fillText(shortTag, p.x + 12, p.y + 3);
        }
      }
      ctx.restore();
    }

    // Update floating glass tooltip for active pin, flipping left/below when other pins sit to the right
    if (this.tooltipEl) {
      if (activePinPos) {
        const tipW = 215;
        const pinsToRight = this.projectedPins.some(
          (other) => other.node.id !== activePinPos!.node.id && other.x > activePinPos!.x + 16,
        );
        const preferLeft = pinsToRight && activePinPos.x > tipW + 24;
        const rawTx = preferLeft ? activePinPos.x - tipW - 12 : activePinPos.x + 14;
        const tx = Math.min(Math.max(rawTx, 14), Math.max(14, w - tipW - 10));
        const ty = Math.min(Math.max(activePinPos.y + 12, 14), Math.max(14, h - 96));
        this.tooltipEl.style.left = `${Math.round(tx)}px`;
        this.tooltipEl.style.top = `${Math.round(ty)}px`;
        this.tooltipEl.style.opacity = "1";
        if (this.tooltipTitleEl) this.tooltipTitleEl.textContent = activePinPos.node.label;
        if (this.tooltipSubEl) this.tooltipSubEl.textContent = activePinPos.node.sub;
        if (this.tooltipDotEl) this.tooltipDotEl.style.background = activePinPos.node.color;
      } else {
        this.tooltipEl.style.opacity = "0";
      }
    }

    ctx.restore();
  }

  private onPointerDown(e: PointerEvent): void {
    if ((e.target as HTMLElement)?.closest("button")) return;
    this.isDragging = true;
    this.dragMoved = false;
    this.lastX = e.clientX;
    this.lastY = e.clientY;
    this.userInteracted = true;
    this.viewport?.setPointerCapture(e.pointerId);
  }

  private onPointerMove(e: PointerEvent): void {
    if (this.isDragging) {
      const dx = e.clientX - this.lastX;
      const dy = e.clientY - this.lastY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) this.dragMoved = true;
      this.lastX = e.clientX;
      this.lastY = e.clientY;
      const sens = 0.35 / Math.max(0.85, this.zoom * 0.75);
      this.targetLon -= dx * sens;
      this.targetLat = Math.max(-65, Math.min(72, this.targetLat + dy * sens));
      return;
    }

    // Hover pin detection
    if (!this.viewport) return;
    const rect = this.viewport.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    let hovered: GlobeNode | null = null;
    for (const pin of this.projectedPins) {
      if (Math.hypot(pin.x - mx, pin.y - my) <= 14) {
        hovered = pin.node;
        break;
      }
    }
    this.viewport.style.cursor = hovered ? "pointer" : "grab";
    if (hovered && hovered.id !== this.activeNodeId) {
      this.activeNodeId = hovered.id;
      this.draw();
    }
  }

  private onPointerUp(e: PointerEvent): void {
    if (!this.isDragging) return;
    this.isDragging = false;
    if (!this.dragMoved && this.viewport) {
      const rect = this.viewport.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      for (const pin of this.projectedPins) {
        if (Math.hypot(pin.x - mx, pin.y - my) <= 16) {
          this.focusNode(pin.node.id);
          this.callbacks.onNodeSelect?.(pin.node);
          break;
        }
      }
    }
  }

  private onWheel(e: WheelEvent): void {
    if (!e.ctrlKey && !e.metaKey) return; // Don't hijack normal page scroll unless pinch/ctrl-zoom
    e.preventDefault();
    this.zoomBy(e.deltaY < 0 ? 0.18 : -0.18);
  }
}
