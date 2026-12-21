import {
  geoCentroid,
  geoDistance,
  geoGraticule10,
  geoInterpolate,
  geoMercator,
  geoOrthographic,
  geoPath,
  type GeoPermissibleObjects,
} from "d3-geo";
import { feature, mesh } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countriesTopoRaw from "world-atlas/countries-110m.json";
import usStatesTopoRaw from "us-atlas/states-10m.json";

export interface GlobeNode {
  id: string;
  lat: number;
  lon: number;
  label: string;
  shortLabel: string;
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
  dashed?: boolean;
}

export interface GlobeSceneData {
  nodes: GlobeNode[];
  arcs: GlobeArc[];
  hasLiveData: boolean;
}

export interface GlobeCallbacks {
  onNodeSelect?: (node: GlobeNode | null) => void;
}

export type MapProjectionMode = "globe" | "flat";

const US_STATE_ABBR: Record<string, string> = {
  Alabama: "AL", Alaska: "AK", Arizona: "AZ", Arkansas: "AR", California: "CA",
  Colorado: "CO", Connecticut: "CT", Delaware: "DE", Florida: "FL", Georgia: "GA",
  Hawaii: "HI", Idaho: "ID", Illinois: "IL", Indiana: "IN", Iowa: "IA",
  Kansas: "KS", Kentucky: "KY", Louisiana: "LA", Maine: "ME", Maryland: "MD",
  Massachusetts: "MA", Michigan: "MI", Minnesota: "MN", Mississippi: "MS", Missouri: "MO",
  Montana: "MT", Nebraska: "NE", Nevada: "NV", "New Hampshire": "NH", "New Jersey": "NJ",
  "New Mexico": "NM", "New York": "NY", "North Carolina": "NC", "North Dakota": "ND",
  Ohio: "OH", Oklahoma: "OK", Oregon: "OR", Pennsylvania: "PA", "Rhode Island": "RI",
  "South Carolina": "SC", "South Dakota": "SD", Tennessee: "TN", Texas: "TX", Utah: "UT",
  Vermont: "VT", Virginia: "VA", Washington: "WA", "West Virginia": "WV",
  Wisconsin: "WI", Wyoming: "WY",
};

// Pre-extract real Natural Earth 110m world + 10m US state geometry once at module load
const worldTopo = countriesTopoRaw as unknown as Topology<{
  countries: GeometryCollection;
  land: GeometryCollection;
}>;
const usTopo = usStatesTopoRaw as unknown as Topology<{
  states: GeometryCollection<{ name?: string }>;
  nation: GeometryCollection;
}>;

const WORLD_LAND = feature(worldTopo, worldTopo.objects.land) as unknown as GeoPermissibleObjects;
const WORLD_COUNTRY_BORDERS = mesh(
  worldTopo,
  worldTopo.objects.countries,
  (a, b) => a !== b,
) as unknown as GeoPermissibleObjects;

const US_NATION = feature(usTopo, usTopo.objects.nation) as unknown as GeoPermissibleObjects;
const US_STATE_BORDERS = mesh(
  usTopo,
  usTopo.objects.states,
  (a, b) => a !== b,
) as unknown as GeoPermissibleObjects;

const US_STATES_FEATURE = feature(usTopo, usTopo.objects.states);
const US_STATE_LABELS: Array<{ abbr: string; lon: number; lat: number }> = [];
for (const feat of US_STATES_FEATURE.features) {
  const name = feat.properties?.name ?? "";
  const abbr = US_STATE_ABBR[name];
  if (!abbr || abbr === "AK" || abbr === "HI" || abbr === "DE" || abbr === "RI" || abbr === "CT" || abbr === "NJ" || abbr === "MD" || abbr === "MA" || abbr === "NH" || abbr === "VT") {
    continue; // Keep spacious continental state codes clean without tiny New England clutter
  }
  const [lon, lat] = geoCentroid(feat as unknown as GeoPermissibleObjects);
  if (Number.isFinite(lon) && Number.isFinite(lat)) {
    US_STATE_LABELS.push({ abbr, lon, lat });
  }
}

const GRATICULE = geoGraticule10();
const SPHERE: GeoPermissibleObjects = { type: "Sphere" };

const STARS = Array.from({ length: 64 }, (_, i) => ({
  x: ((i * 73 + 19) % 100) / 100,
  y: ((i * 41 + 13) % 100) / 100,
  r: i % 4 === 0 ? 1.25 : 0.7,
  a: 0.14 + (i % 5) * 0.065,
}));

function toRad(deg: number): number {
  return (deg * Math.PI) / 180;
}

interface LabelBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

function boxesOverlap(a: LabelBox, b: LabelBox, pad = 4): boolean {
  return !(
    a.x + a.w + pad < b.x ||
    b.x + b.w + pad < a.x ||
    a.y + a.h + pad < b.y ||
    b.y + b.h + pad < a.y
  );
}

export class GlobeController {
  private viewport: HTMLElement | null = null;
  private canvas: HTMLCanvasElement | null = null;
  private hudEl: HTMLElement | null = null;
  private hudTitleEl: HTMLElement | null = null;
  private hudSubEl: HTMLElement | null = null;
  private hudDotEl: HTMLElement | null = null;
  private ro: ResizeObserver | null = null;
  private rafId: number | null = null;

  private scene: GlobeSceneData = { nodes: [], arcs: [], hasLiveData: false };
  private routeFilter: "all" | "w365" | "citrix" | "host" = "all";
  private projectionMode: MapProjectionMode = "globe";
  private activeNodeId: string | null = null;
  private callbacks: GlobeCallbacks = {};

  private rotLon = -94;
  private rotLat = 37;
  private targetLon = -94;
  private targetLat = 37;
  private defaultLon = -94;
  private defaultLat = 37;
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
    this.hudEl = viewport.querySelector<HTMLElement>("#globe-hud");
    this.hudTitleEl = viewport.querySelector<HTMLElement>("#globe-hud-title");
    this.hudSubEl = viewport.querySelector<HTMLElement>("#globe-hud-sub");
    this.hudDotEl = viewport.querySelector<HTMLElement>("#globe-hud-dot");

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

  public setProjectionMode(mode: MapProjectionMode): void {
    if (this.projectionMode === mode) return;
    this.projectionMode = mode;
    this.computeAutoCamera();
    this.userInteracted = false;
    this.draw();
  }

  public getProjectionMode(): MapProjectionMode {
    return this.projectionMode;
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
    this.userInteracted = true;
    this.draw();
  }

  public zoomBy(delta: number): void {
    const maxZ = this.projectionMode === "flat" ? 6.0 : 3.2;
    this.targetZoom = Math.max(0.85, Math.min(maxZ, this.targetZoom + delta));
    this.userInteracted = true;
    this.draw();
  }

  public resetView(): void {
    this.computeAutoCamera();
    this.userInteracted = false;
    this.draw();
  }

  public captureSnapshot(): {
    dataUrl: string;
    width: number;
    height: number;
    projectionMode: MapProjectionMode;
  } | null {
    if (!this.canvas || this.canvas.width <= 0 || this.canvas.height <= 0) {
      return null;
    }
    try {
      this.draw();
      const dataUrl = this.canvas.toDataURL("image/png");
      if (!dataUrl.startsWith("data:image/png;base64,")) return null;
      return {
        dataUrl,
        width: this.canvas.width,
        height: this.canvas.height,
        projectionMode: this.projectionMode,
      };
    } catch {
      return null;
    }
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
    this.hudEl = null;
    this.hudTitleEl = null;
    this.hudSubEl = null;
    this.hudDotEl = null;
  }

  private computeAutoCamera(): void {
    if (this.scene.nodes.length === 0) {
      this.defaultLon = -94;
      this.defaultLat = 36;
      this.defaultZoom = this.projectionMode === "flat" ? 1.5 : 1.04;
      this.targetLon = this.defaultLon;
      this.targetLat = this.defaultLat;
      this.targetZoom = this.defaultZoom;
      return;
    }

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

    let autoZoom: number;
    if (this.projectionMode === "flat") {
      if (maxSpanDeg < 6) autoZoom = 3.8;
      else if (maxSpanDeg < 14) autoZoom = 2.9;
      else if (maxSpanDeg < 26) autoZoom = 2.2;
      else if (maxSpanDeg < 50) autoZoom = 1.55;
      else autoZoom = 1.05;
    } else {
      // Keep the 3D Earth horizon visible and crisp while giving regional US/EU routes clarity
      if (maxSpanDeg < 6) autoZoom = 1.65;
      else if (maxSpanDeg < 14) autoZoom = 1.42;
      else if (maxSpanDeg < 26) autoZoom = 1.24;
      else if (maxSpanDeg < 48) autoZoom = 1.1;
      else autoZoom = 0.98;
    }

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
    const nextW = Math.round(rect.width);
    const nextH = Math.round(rect.height);
    if (nextW <= 0 || nextH <= 0) return;
    const nextDpr = Math.min(window.devicePixelRatio || 1, 2);
    const targetBufW = Math.round(nextW * nextDpr);
    const targetBufH = Math.round(nextH * nextDpr);
    if (
      nextW === this.width &&
      nextH === this.height &&
      nextDpr === this.dpr &&
      this.canvas.width === targetBufW &&
      this.canvas.height === targetBufH
    ) {
      return;
    }
    this.width = nextW;
    this.height = nextH;
    this.dpr = nextDpr;
    this.canvas.width = targetBufW;
    this.canvas.height = targetBufH;
  }

  private startLoop(): void {
    if (this.rafId !== null) return;
    const step = () => {
      if (!this.canvas || !this.viewport) {
        this.rafId = null;
        return;
      }

      if (!this.isDragging && !this.reducedMotion && !this.scene.hasLiveData && this.projectionMode === "globe") {
        this.targetLon += 0.12;
      }

      let dLon = this.targetLon - this.rotLon;
      while (dLon > 180) dLon -= 360;
      while (dLon < -180) dLon += 360;
      this.rotLon += dLon * 0.12;
      this.rotLat += (this.targetLat - this.rotLat) * 0.12;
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

    const cx = w * 0.5;
    const cy = h * 0.5;
    const baseRadius = Math.min(w, h) * 0.43;

    const isGlobe = this.projectionMode === "globe";
    const radius = baseRadius * this.zoom;

    const proj = isGlobe
      ? geoOrthographic()
          .scale(radius)
          .translate([cx, cy])
          .rotate([-this.rotLon, -this.rotLat, 0])
          .clipAngle(90)
      : geoMercator()
          .scale(baseRadius * 0.72 * this.zoom)
          .center([this.rotLon, this.rotLat])
          .translate([cx, cy]);

    const path = geoPath(proj, ctx);

    const isVisibleLonLat = (lon: number, lat: number): boolean => {
      if (!isGlobe) return true;
      return geoDistance([lon, lat], [this.rotLon, this.rotLat]) < Math.PI / 2 - 0.015;
    };

    const projectElevated = (lon: number, lat: number, altFrac: number): [number, number] | null => {
      if (!isGlobe) {
        const pt = proj([lon, lat]);
        if (!pt) return null;
        return [pt[0], pt[1] - altFrac * baseRadius * 0.85];
      }
      if (geoDistance([lon, lat], [this.rotLon, this.rotLat]) > Math.PI / 2 + 0.05) {
        return null;
      }
      const elevated = geoOrthographic()
        .scale(radius * (1 + altFrac))
        .translate([cx, cy])
        .rotate([-this.rotLon, -this.rotLat, 0]);
      const pt = elevated([lon, lat]);
      return pt ? [pt[0], pt[1]] : null;
    };

    if (isGlobe) {
      // Deep space starfield
      for (const s of STARS) {
        ctx.fillStyle = `rgba(203, 213, 225, ${s.a})`;
        ctx.beginPath();
        ctx.arc(s.x * w, s.y * h, s.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Outer atmospheric Fresnel rim halo
      const halo = ctx.createRadialGradient(cx, cy, radius * 0.86, cx, cy, radius * 1.15);
      halo.addColorStop(0, "rgba(16, 185, 129, 0)");
      halo.addColorStop(0.68, "rgba(56, 189, 248, 0.16)");
      halo.addColorStop(0.88, "rgba(16, 185, 129, 0.12)");
      halo.addColorStop(1, "rgba(16, 185, 129, 0)");
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.15, 0, Math.PI * 2);
      ctx.fill();

      // 3D Ocean Sphere with directional lighting
      const oceanGrad = ctx.createRadialGradient(
        cx - radius * 0.34,
        cy - radius * 0.34,
        radius * 0.08,
        cx,
        cy,
        radius,
      );
      oceanGrad.addColorStop(0, "#172b4d");
      oceanGrad.addColorStop(0.55, "#0d1a33");
      oceanGrad.addColorStop(1, "#060d1c");
      ctx.fillStyle = oceanGrad;
      ctx.beginPath();
      path(SPHERE);
      ctx.fill();

      // Clip interior features to sphere
      ctx.save();
      ctx.beginPath();
      path(SPHERE);
      ctx.clip();
    } else {
      // Crisp dark cartographic ocean canvas for 2D regional mode
      const flatBg = ctx.createLinearGradient(0, 0, 0, h);
      flatBg.addColorStop(0, "#0c172b");
      flatBg.addColorStop(1, "#08101f");
      ctx.fillStyle = flatBg;
      ctx.fillRect(0, 0, w, h);
      ctx.save();
    }

    // Subtle 10° / 15° Graticule
    ctx.beginPath();
    path(GRATICULE);
    ctx.strokeStyle = "rgba(148, 179, 219, 0.085)";
    ctx.lineWidth = 0.75;
    ctx.stroke();

    // Real Natural Earth 110m World Landmasses
    ctx.beginPath();
    path(WORLD_LAND);
    ctx.fillStyle = "#1b2c47";
    ctx.fill();
    ctx.strokeStyle = "#48658c";
    ctx.lineWidth = 0.9;
    ctx.stroke();

    // Real 110m World Country Borders
    ctx.beginPath();
    path(WORLD_COUNTRY_BORDERS);
    ctx.strokeStyle = "rgba(148, 179, 219, 0.24)";
    ctx.lineWidth = 0.7;
    ctx.stroke();

    // High-resolution 10m US Coastlines (Great Lakes, Florida, Texas Gulf Coast, Chesapeake)
    ctx.beginPath();
    path(US_NATION);
    ctx.fillStyle = "#1e3250";
    ctx.fill();
    ctx.strokeStyle = "#5b7da8";
    ctx.lineWidth = 0.95;
    ctx.stroke();

    // Crisp US State Borders
    ctx.beginPath();
    path(US_STATE_BORDERS);
    ctx.strokeStyle = "rgba(148, 179, 219, 0.28)";
    ctx.lineWidth = 0.7;
    ctx.stroke();

    // Subtle US State 2-letter abbreviations when zoomed reasonably into North America
    if ((isGlobe && this.zoom >= 1.15) || (!isGlobe && this.zoom >= 1.35)) {
      ctx.font = '500 9px "Plus Jakarta Sans", sans-serif';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = "rgba(148, 179, 219, 0.36)";
      for (const st of US_STATE_LABELS) {
        if (!isVisibleLonLat(st.lon, st.lat)) continue;
        const pt = proj([st.lon, st.lat]);
        if (!pt || pt[0] < 16 || pt[0] > w - 16 || pt[1] < 16 || pt[1] > h - 16) continue;
        ctx.fillText(st.abbr, pt[0], pt[1]);
      }
      ctx.textAlign = "start";
      ctx.textBaseline = "alphabetic";
    }

    // Soft 3D spherical limb shading overlay
    if (isGlobe) {
      const shade = ctx.createRadialGradient(
        cx - radius * 0.25,
        cy - radius * 0.25,
        radius * 0.55,
        cx,
        cy,
        radius,
      );
      shade.addColorStop(0, "rgba(255, 255, 255, 0.03)");
      shade.addColorStop(0.78, "rgba(0, 0, 0, 0)");
      shade.addColorStop(1, "rgba(2, 6, 18, 0.45)");
      ctx.fillStyle = shade;
      ctx.beginPath();
      path(SPHERE);
      ctx.fill();
    }

    ctx.restore();

    // Crisp outer horizon ring in 3D mode
    if (isGlobe) {
      ctx.strokeStyle = "rgba(96, 165, 250, 0.34)";
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      path(SPHERE);
      ctx.stroke();
    }

    // Elevated 3D Geodesic Arcs + Ground Shadow + Comet Trails
    for (const arc of this.scene.arcs) {
      const isVisible =
        this.routeFilter === "all" ||
        this.routeFilter === arc.routeGroup ||
        (this.routeFilter === "host" && arc.routeGroup === "host");
      const alpha = isVisible ? 1 : 0.16;

      const interp = geoInterpolate([arc.from.lon, arc.from.lat], [arc.to.lon, arc.to.lat]);
      const angularDist = geoDistance([arc.from.lon, arc.from.lat], [arc.to.lon, arc.to.lat]);
      const peakAlt = Math.max(0.035, Math.min(0.24, angularDist * 0.32));
      const steps = 48;

      // 1. Ground shadow projected on sphere surface for true 3D height cue
      ctx.save();
      ctx.globalAlpha = alpha * 0.35;
      ctx.strokeStyle = "#020617";
      ctx.lineWidth = isVisible ? 2.2 : 1;
      ctx.beginPath();
      let started = false;
      for (let i = 0; i <= steps; i++) {
        const [lon, lat] = interp(i / steps);
        if (!isVisibleLonLat(lon, lat)) {
          started = false;
          continue;
        }
        const pt = proj([lon, lat]);
        if (pt) {
          if (!started) {
            ctx.moveTo(pt[0], pt[1]);
            started = true;
          } else {
            ctx.lineTo(pt[0], pt[1]);
          }
        }
      }
      ctx.stroke();
      ctx.restore();

      // 2. Elevated glowing geodesic arc
      ctx.save();
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = arc.color;
      ctx.lineWidth = isVisible ? (arc.dashed ? 1.8 : 2.5) : 1.1;
      if (arc.dashed) ctx.setLineDash([5, 4]);
      ctx.shadowColor = arc.glow;
      ctx.shadowBlur = isVisible ? 10 : 0;

      ctx.beginPath();
      started = false;
      for (let i = 0; i <= steps; i++) {
        const t = i / steps;
        const [lon, lat] = interp(t);
        const alt = Math.sin(Math.PI * t) * peakAlt;
        const pt = projectElevated(lon, lat, alt);
        if (pt) {
          if (!started) {
            ctx.moveTo(pt[0], pt[1]);
            started = true;
          } else {
            ctx.lineTo(pt[0], pt[1]);
          }
        } else {
          started = false;
        }
      }
      ctx.stroke();
      ctx.setLineDash([]);

      // 3. Multi-point glowing comet pulse traveling along active arc
      if (isVisible && !this.reducedMotion) {
        const phaseOffset =
          arc.routeGroup === "citrix" ? 0.35 : arc.routeGroup === "host" ? 0.68 : 0;
        const headT = (this.animTime * 0.38 + phaseOffset) % 1;
        const tailSteps = 8;
        for (let k = tailSteps; k >= 0; k--) {
          const tt = headT - k * 0.018;
          if (tt < 0 || tt > 1) continue;
          const [lon, lat] = interp(tt);
          const alt = Math.sin(Math.PI * tt) * peakAlt;
          const pt = projectElevated(lon, lat, alt);
          if (!pt) continue;
          const frac = 1 - k / (tailSteps + 1);
          ctx.globalAlpha = frac * 0.95;
          ctx.fillStyle = k === 0 ? "#ffffff" : arc.color;
          ctx.shadowColor = arc.color;
          ctx.shadowBlur = k === 0 ? 10 : 4;
          ctx.beginPath();
          ctx.arc(pt[0], pt[1], k === 0 ? 3.0 : 1.2 + frac * 1.4, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.restore();
    }

    // Beacon Pins + Screen-Space Collision-Free Labels
    this.projectedPins = [];
    const pulse = this.reducedMotion ? 0.5 : Math.sin(this.animTime * 3.0) * 0.5 + 0.5;
    let activeNode: GlobeNode | null = null;

    for (const node of this.scene.nodes) {
      if (!isVisibleLonLat(node.lon, node.lat)) continue;
      const pt = proj([node.lon, node.lat]);
      if (!pt) continue;
      if (pt[0] < -20 || pt[0] > w + 20 || pt[1] < -20 || pt[1] > h + 20) continue;

      this.projectedPins.push({ node, x: pt[0], y: pt[1] });
      const isSelected = node.id === this.activeNodeId;
      if (isSelected) activeNode = node;

      ctx.save();
      // Soft halo ring
      ctx.strokeStyle = node.color;
      ctx.globalAlpha = isSelected ? 0.65 - pulse * 0.35 : 0.3;
      ctx.lineWidth = isSelected ? 1.8 : 1.3;
      ctx.beginPath();
      ctx.arc(pt[0], pt[1], (isSelected ? 7.5 : 5) + pulse * 5.5, 0, Math.PI * 2);
      ctx.stroke();

      // Core pin dot
      ctx.globalAlpha = 1;
      ctx.fillStyle = node.color;
      ctx.shadowColor = node.color;
      ctx.shadowBlur = isSelected ? 10 : 5;
      ctx.beginPath();
      ctx.arc(pt[0], pt[1], isSelected ? 5.0 : 3.8, 0, Math.PI * 2);
      ctx.fill();

      ctx.shadowBlur = 0;
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 1.6;
      ctx.stroke();
      ctx.restore();
    }

    // Reserve occupied zones: zoom controls (top-right), legend (bottom-left), HUD (bottom-right), and all pins
    const occupied: LabelBox[] = [
      { x: w - 96, y: 0, w: 96, h: 160 }, // zoom & 3D/2D controls
      { x: 0, y: h - 52, w: 290, h: 52 }, // legend
      { x: w - 280, y: h - 78, w: 280, h: 78 }, // docked HUD
      ...this.projectedPins.map((p) => ({ x: p.x - 10, y: p.y - 10, w: 20, h: 20 })),
    ];

    // Place crisp pill labels for every visible pin using 8-direction collision avoidance
    ctx.font = '600 10.5px "JetBrains Mono", monospace';
    for (const pin of this.projectedPins) {
      const text = pin.node.shortLabel;
      const padX = 7;
      const boxH = 20;
      const boxW = Math.ceil(ctx.measureText(text).width + padX * 2 + 8);
      const isSelected = pin.node.id === this.activeNodeId;

      const candidates: Array<{ x: number; y: number; dist: number }> = [
        { x: pin.x + 12, y: pin.y - boxH / 2, dist: 1 }, // right
        { x: pin.x - boxW - 12, y: pin.y - boxH / 2, dist: 1 }, // left
        { x: pin.x - boxW / 2, y: pin.y - boxH - 12, dist: 1.1 }, // top
        { x: pin.x - boxW / 2, y: pin.y + 12, dist: 1.1 }, // bottom
        { x: pin.x + 12, y: pin.y - boxH - 10, dist: 1.3 }, // top-right
        { x: pin.x - boxW - 12, y: pin.y - boxH - 10, dist: 1.3 }, // top-left
        { x: pin.x + 12, y: pin.y + 12, dist: 1.3 }, // bottom-right
        { x: pin.x - boxW - 12, y: pin.y + 12, dist: 1.3 }, // bottom-left
        { x: pin.x - boxW / 2, y: pin.y - boxH - 28, dist: 2.0 }, // far top
        { x: pin.x - boxW / 2, y: pin.y + 28, dist: 2.0 }, // far bottom
      ];

      let bestBox: LabelBox = { x: candidates[0].x, y: candidates[0].y, w: boxW, h: boxH };
      let bestCost = Number.POSITIVE_INFINITY;

      for (const cand of candidates) {
        const box: LabelBox = { x: cand.x, y: cand.y, w: boxW, h: boxH };
        let cost = cand.dist;
        // Heavy penalty for going off-canvas
        if (box.x < 10 || box.y < 10 || box.x + box.w > w - 10 || box.y + box.h > h - 10) {
          cost += 500;
        }
        // Penalty for overlapping any existing pin, label, or HUD control
        for (const occ of occupied) {
          if (boxesOverlap(box, occ, 4)) {
            cost += 120;
          }
        }
        if (cost < bestCost) {
          bestCost = cost;
          bestBox = box;
        }
      }

      occupied.push(bestBox);

      // Subtle hairline leader connector if label was nudged further from pin
      const boxCx = bestBox.x + bestBox.w / 2;
      const boxCy = bestBox.y + bestBox.h / 2;
      if (Math.hypot(boxCx - pin.x, boxCy - pin.y) > boxW * 0.55 + 16) {
        ctx.save();
        ctx.strokeStyle = "rgba(148, 163, 184, 0.45)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pin.x, pin.y);
        ctx.lineTo(
          Math.max(bestBox.x, Math.min(bestBox.x + bestBox.w, pin.x)),
          Math.max(bestBox.y, Math.min(bestBox.y + bestBox.h, pin.y)),
        );
        ctx.stroke();
        ctx.restore();
      }

      // Rounded glass pill background
      ctx.save();
      const bx = Math.round(bestBox.x);
      const by = Math.round(bestBox.y);
      const rCorner = 5;
      ctx.beginPath();
      ctx.roundRect(bx, by, boxW, boxH, rCorner);
      ctx.fillStyle = isSelected ? "rgba(15, 23, 42, 0.94)" : "rgba(15, 23, 42, 0.80)";
      ctx.fill();
      ctx.strokeStyle = isSelected ? pin.node.color : "rgba(148, 163, 184, 0.30)";
      ctx.lineWidth = isSelected ? 1.25 : 0.9;
      ctx.stroke();

      // Tiny colored dot inside pill
      ctx.fillStyle = pin.node.color;
      ctx.beginPath();
      ctx.arc(bx + 7, by + boxH / 2, 2.6, 0, Math.PI * 2);
      ctx.fill();

      // Crisp label text
      ctx.fillStyle = isSelected ? "#ffffff" : "#e2e8f0";
      ctx.fillText(text, bx + 13, by + 13.5);
      ctx.restore();
    }

    // Update Docked Glass Inspector HUD (bottom-right, never covers pins or arcs)
    if (this.hudEl) {
      const displayNode = activeNode ?? this.scene.nodes[0] ?? null;
      if (displayNode) {
        this.hudEl.style.opacity = "1";
        if (this.hudTitleEl) this.hudTitleEl.textContent = displayNode.label;
        if (this.hudSubEl) this.hudSubEl.textContent = displayNode.sub;
        if (this.hudDotEl) this.hudDotEl.style.background = displayNode.color;
      } else {
        this.hudEl.style.opacity = "0";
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
      const sens = 0.34 / Math.max(0.85, this.zoom * 0.85);
      this.targetLon -= dx * sens;
      this.targetLat = Math.max(-62, Math.min(72, this.targetLat + dy * sens));
      return;
    }

    if (!this.viewport) return;
    const rect = this.viewport.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    let hovered: GlobeNode | null = null;
    for (const pin of this.projectedPins) {
      if (Math.hypot(pin.x - mx, pin.y - my) <= 15) {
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
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    this.zoomBy(e.deltaY < 0 ? 0.22 : -0.22);
  }
}
