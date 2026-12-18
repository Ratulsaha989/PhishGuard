document.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("url-input");
  document.querySelectorAll("[data-url]").forEach((button) => button.addEventListener("click", () => { if (input) { input.value = button.dataset.url; input.focus(); } }));
  const form = document.getElementById("scan-form"), scanButton = document.getElementById("scan-button");
  if (form && scanButton) {
    form.addEventListener("submit", () => { scanButton.disabled = true; scanButton.textContent = "Analyzing…"; });
    window.addEventListener("pageshow", () => { scanButton.disabled = false; scanButton.innerHTML = "Analyze URL <span>→</span>"; });
  }

  // QR decoding is client-side. Decoded URLs are never opened automatically.
  const fileInput=document.getElementById("qr-file"), video=document.getElementById("qr-video"), canvas=document.getElementById("qr-canvas");
  const placeholder=document.getElementById("qr-placeholder"), status=document.getElementById("qr-status"), resultBox=document.getElementById("qr-result");
  const decodedText=document.getElementById("qr-text"), note=document.getElementById("qr-note"), useButton=document.getElementById("use-qr-url");
  const startButton=document.getElementById("camera-start"), stopButton=document.getElementById("camera-stop");
  let stream=null, animationId=null, lastDecoded="";
  function stopCamera(){ if(animationId) cancelAnimationFrame(animationId); animationId=null; if(stream) stream.getTracks().forEach(t=>t.stop()); stream=null; if(video) video.srcObject=null; if(startButton) startButton.disabled=false; if(stopButton) stopButton.disabled=true; }
  function showDecoded(value){ stopCamera(); lastDecoded=value; resultBox.hidden=false; decodedText.textContent=value; placeholder.hidden=true; video.style.display="none";
    value=String(value).trim(); lastDecoded=value; decodedText.textContent=value;
    let parsed=null; try{parsed=new URL(value)}catch(e){}
    let web=parsed && (parsed.protocol==="http:" || parsed.protocol==="https:");
    if(!web && !/^[a-z][a-z0-9+.\-]*:(?!\d+([\/?#]|$))/i.test(value) && /^[^\s\/?#]+\.[a-z]{2,}([\/?#:]\S*)?$/i.test(value)){ web=true; }
    if(web){note.textContent="A web URL was found. Choose Analyze this URL to run the PhishGuard checks. The website will not be opened.";useButton.hidden=false;status.textContent="QR decoded. Review the destination before analysis."}
    else{note.textContent="This QR contains non-web content. It has not been opened or executed.";useButton.hidden=true;status.textContent="QR decoded, but it is not an HTTP/HTTPS URL."}
  }
  function decodeImage(image){ if(!window.jsQR){status.textContent="QR decoder did not load. Check your internet connection and reload.";return;}
    const ctx=canvas.getContext("2d",{willReadFrequently:true}), max=1600, scale=Math.min(1,max/Math.max(image.width,image.height));
    canvas.width=Math.max(1,Math.round(image.width*scale));canvas.height=Math.max(1,Math.round(image.height*scale));ctx.drawImage(image,0,0,canvas.width,canvas.height);
    const d=ctx.getImageData(0,0,canvas.width,canvas.height), code=window.jsQR(d.data,d.width,d.height,{inversionAttempts:"attemptBoth"});
    if(code)showDecoded(code.data);else status.textContent="No QR code detected. Try a sharper image with the complete QR visible.";
  }
  if(fileInput) fileInput.addEventListener("change",()=>{const file=fileInput.files&&fileInput.files[0];if(!file)return;if(!file.type.startsWith("image/")){status.textContent="Choose an image file.";return;}if(file.size>10*1024*1024){status.textContent="Image too large. Maximum size is 10 MB.";return;}
    stopCamera();resultBox.hidden=true;placeholder.hidden=false;video.style.display="none";status.textContent="Decoding QR image…";const img=new Image(),url=URL.createObjectURL(file);
    img.onload=()=>{decodeImage(img);URL.revokeObjectURL(url);fileInput.value=""};img.onerror=()=>{status.textContent="Could not read image.";URL.revokeObjectURL(url);fileInput.value=""};img.src=url;
  });
  function scanFrame(){if(!stream)return;if(video.readyState===video.HAVE_ENOUGH_DATA&&video.videoWidth>0&&window.jsQR){const ctx=canvas.getContext("2d",{willReadFrequently:true});canvas.width=video.videoWidth;canvas.height=video.videoHeight;ctx.drawImage(video,0,0);const d=ctx.getImageData(0,0,canvas.width,canvas.height),code=window.jsQR(d.data,d.width,d.height,{inversionAttempts:"attemptBoth"});if(code){showDecoded(code.data);return;}}animationId=requestAnimationFrame(scanFrame)}
  async function startCamera(){if(!navigator.mediaDevices?.getUserMedia){status.textContent="Camera unavailable. Use QR image upload instead.";return;}if(!window.jsQR){status.textContent="QR decoder did not load. Check internet and reload.";return;}
    try{resultBox.hidden=true;stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"}},audio:false});video.srcObject=stream;video.style.display="block";placeholder.hidden=true;await video.play();startButton.disabled=true;stopButton.disabled=false;status.textContent="Camera active. Hold a QR code in view.";scanFrame();}
    catch(e){stopCamera();status.textContent=e.name==="NotAllowedError"?"Camera permission denied. Allow access or upload an image.":"Could not start camera. Try image upload.";}}
  if(startButton)startButton.addEventListener("click",startCamera);if(stopButton)stopButton.addEventListener("click",()=>{stopCamera();status.textContent="Camera stopped."});
  if(useButton)useButton.addEventListener("click",()=>{if(!input||!lastDecoded)return;input.value=lastDecoded;input.scrollIntoView({behavior:"smooth",block:"center"});input.focus();status.textContent="URL inserted into URL analyzer. Review it and press Analyze URL."});
  window.addEventListener("beforeunload",stopCamera);
});
