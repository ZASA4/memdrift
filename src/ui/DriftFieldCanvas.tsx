import { useEffect, useRef } from 'react';
import type { AuditVerdict } from '../engine/types';

export type HardwareRenderMode = 'WEBGPU WGSL' | 'CANVAS2D HW';

interface DriftFieldCanvasProps {
  jsDivergence: number;
  psi: number;
  verdict: AuditVerdict;
  className?: string;
  onModeDetected?: (mode: HardwareRenderMode) => void;
}

const WGSL_SHADER = /* wgsl */ `
struct Uniforms {
  time: f32,
  entropy: f32,
  severity: f32,
  aspect: f32,
};

@group(0) @binding(0) var<uniform> u: Uniforms;

struct VsOut {
  @builtin(position) pos: vec4f,
  @location(0) uv: vec2f,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
  var positions = array<vec2f, 6>(
    vec2f(-1.0, -1.0), vec2f(1.0, -1.0), vec2f(-1.0, 1.0),
    vec2f(-1.0, 1.0), vec2f(1.0, -1.0), vec2f(1.0, 1.0)
  );
  let p = positions[idx];
  var out: VsOut;
  out.pos = vec4f(p, 0.0, 1.0);
  out.uv = p * 0.5 + 0.5;
  return out;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4f {
  let uv = vec2f(in.uv.x * u.aspect, in.uv.y);
  let speed = 0.55 + u.entropy * 1.65;
  let t = u.time * speed;

  let w1 = sin(uv.x * 5.2 + t + sin(uv.y * 4.0 - t * 0.7) * (0.4 + u.entropy * 1.9));
  let w2 = cos(uv.y * 6.8 - t * 0.85 + cos(uv.x * 3.6 + t * 0.5) * (0.3 + u.entropy * 1.6));
  let field = 0.5 + 0.25 * (w1 + w2);
  let ridge = pow(max(0.0001, 1.0 - abs(w1 - w2) * 0.65), 2.4);

  let colEmerald = vec3f(0.06, 0.73, 0.51);
  let colCyan = vec3f(0.12, 0.80, 0.92);
  let colAmber = vec3f(0.96, 0.63, 0.08);
  let colCrimson = vec3f(0.95, 0.24, 0.37);

  let calmMix = mix(colEmerald, colCyan, field);
  var activeCol = calmMix;
  if (u.severity > 0.75) {
    activeCol = mix(vec3f(0.32, 0.05, 0.11), colCrimson, ridge * 0.85 + field * 0.35);
  } else if (u.severity > 0.25) {
    activeCol = mix(vec3f(0.28, 0.18, 0.04), colAmber, ridge * 0.75 + field * 0.35);
  } else {
    activeCol = mix(vec3f(0.03, 0.16, 0.14), calmMix, ridge * 0.72 + field * 0.28);
  }

  let scanline = 0.92 + 0.08 * sin(in.uv.y * 90.0);
  return vec4f(activeCol * scanline, 0.92);
}
`;

export function DriftFieldCanvas({
  jsDivergence,
  psi,
  verdict,
  className,
  onModeDetected,
}: DriftFieldCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const metricsRef = useRef({ jsDivergence, psi, verdict });
  metricsRef.current = { jsDivergence, psi, verdict };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    let cancelled = false;
    let rafId = 0;
    let gpuDevice: GPUDevice | null = null;

    const resizeCanvas = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      const w = Math.min(4096, Math.max(64, Math.floor(rect.width * dpr)));
      const h = Math.min(2048, Math.max(32, Math.floor(rect.height * dpr)));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
    };

    resizeCanvas();
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resizeCanvas) : null;
    ro?.observe(canvas);

    const startCanvas2D = () => {
      if (cancelled) return;
      onModeDetected?.('CANVAS2D HW');
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      const t0 = performance.now();

      const draw2d = (now: number) => {
        if (cancelled) return;
        const { jsDivergence: jsd, psi: pVal, verdict: vState } = metricsRef.current;
        const entropy = Math.min(1, jsd * 1.4 + pVal * 0.25);
        const w = canvas.width;
        const h = canvas.height;
        const t = ((now - t0) / 1000) * (0.65 + entropy * 1.8);

        ctx.fillStyle = '#06090f';
        ctx.fillRect(0, 0, w, h);

        const hueBase =
          vState === 'CRITICAL DECAY'
            ? '244, 63, 94'
            : vState === 'DRIFT WARN'
              ? '245, 158, 11'
              : '16, 185, 129';
        const hueAccent =
          vState === 'CRITICAL DECAY'
            ? '251, 113, 133'
            : vState === 'DRIFT WARN'
              ? '251, 191, 36'
              : '34, 211, 238';

        const grad = ctx.createLinearGradient(0, 0, w, h);
        grad.addColorStop(0, `rgba(${hueBase}, 0.22)`);
        grad.addColorStop(0.5, `rgba(${hueAccent}, 0.08)`);
        grad.addColorStop(1, `rgba(${hueBase}, 0.20)`);
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, w, h);

        const bands = 5;
        for (let b = 0; b < bands; b++) {
          ctx.beginPath();
          const amp = (h * (0.09 + entropy * 0.22)) * (1 - b * 0.12);
          const yMid = (h / (bands + 1)) * (b + 1);
          const step = Math.max(8, Math.floor(w / 72));
          for (let x = 0; x <= w; x += step) {
            const nx = x / w;
            const y =
              yMid +
              Math.sin(nx * (6 + b * 1.5) + t + b) * amp +
              Math.cos(nx * (11 + entropy * 8) - t * 1.2) * (amp * 0.42);
            if (x === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          ctx.strokeStyle = `rgba(${b % 2 === 0 ? hueBase : hueAccent}, ${0.34 - b * 0.04})`;
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }

        rafId = requestAnimationFrame(draw2d);
      };
      rafId = requestAnimationFrame(draw2d);
    };

    const boot = async () => {
      try {
        if (typeof navigator === 'undefined' || !navigator.gpu) {
          startCanvas2D();
          return;
        }
        const adapter = await navigator.gpu.requestAdapter();
        if (!adapter || cancelled) {
          startCanvas2D();
          return;
        }
        const device = await adapter.requestDevice();
        if (cancelled) {
          device.destroy();
          return;
        }
        const gpuCtx = canvas.getContext('webgpu');
        if (!gpuCtx) {
          device.destroy();
          startCanvas2D();
          return;
        }

        gpuDevice = device;
        const format = navigator.gpu.getPreferredCanvasFormat();
        gpuCtx.configure({ device, format, alphaMode: 'premultiplied' });

        const module = device.createShaderModule({ code: WGSL_SHADER });
        const pipeline = device.createRenderPipeline({
          layout: 'auto',
          vertex: { module, entryPoint: 'vs_main' },
          fragment: { module, entryPoint: 'fs_main', targets: [{ format }] },
          primitive: { topology: 'triangle-list' },
        });

        const uniformBuffer = device.createBuffer({
          size: 16,
          usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
        });

        const bindGroup = device.createBindGroup({
          layout: pipeline.getBindGroupLayout(0),
          entries: [{ binding: 0, resource: { buffer: uniformBuffer } }],
        });

        onModeDetected?.('WEBGPU WGSL');
        const t0 = performance.now();
        const uniformData = new Float32Array(4);

        const renderGpu = (now: number) => {
          if (cancelled || !gpuDevice) return;
          try {
            const { jsDivergence: jsd, psi: pVal, verdict: vState } = metricsRef.current;
            uniformData[0] = (now - t0) / 1000;
            uniformData[1] = Math.min(1, jsd * 1.45 + pVal * 0.25);
            uniformData[2] = vState === 'CRITICAL DECAY' ? 1.0 : vState === 'DRIFT WARN' ? 0.5 : 0.0;
            uniformData[3] = canvas.width / Math.max(1, canvas.height);

            device.queue.writeBuffer(uniformBuffer, 0, uniformData);

            const encoder = device.createCommandEncoder();
            const view = gpuCtx.getCurrentTexture().createView();
            const pass = encoder.beginRenderPass({
              colorAttachments: [
                {
                  view,
                  clearValue: { r: 0.02, g: 0.03, b: 0.05, a: 1.0 },
                  loadOp: 'clear',
                  storeOp: 'store',
                },
              ],
            });
            pass.setPipeline(pipeline);
            pass.setBindGroup(0, bindGroup);
            pass.draw(6);
            pass.end();
            device.queue.submit([encoder.finish()]);

            rafId = requestAnimationFrame(renderGpu);
          } catch {
            gpuDevice?.destroy();
            gpuDevice = null;
            startCanvas2D();
          }
        };

        rafId = requestAnimationFrame(renderGpu);
      } catch {
        startCanvas2D();
      }
    };

    void boot();

    return () => {
      cancelled = true;
      cancelAnimationFrame(rafId);
      ro?.disconnect();
      gpuDevice?.destroy();
    };
  }, [onModeDetected]);

  return <canvas ref={canvasRef} className={className ?? 'drift-canvas-backdrop'} aria-hidden="true" />;
}
