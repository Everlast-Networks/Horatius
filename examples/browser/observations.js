export function horatiusBrowserObservation() {
  let renderer = 'unknown';
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl');
    const ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
    if (ext) {
      const text = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      renderer = /swiftshader|llvmpipe|software rasterizer/i.test(text)
        ? 'software' : 'unknown';
    }
  } catch (_) { }
  const width = Number.isInteger(window.innerWidth) && window.innerWidth <= 16384 ? window.innerWidth : 0;
  const height = Number.isInteger(window.innerHeight) && window.innerHeight <= 16384 ? window.innerHeight : 0;
  return {
    webdriver: typeof navigator.webdriver === 'boolean' ? navigator.webdriver : null,
    renderer,
    width,
    height,
    mobile: typeof navigator.userAgentData?.mobile === 'boolean' ? navigator.userAgentData.mobile : null,
    touch: typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints > 0 : null
  };
}
