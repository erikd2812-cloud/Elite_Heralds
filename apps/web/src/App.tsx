import { FormEvent, useMemo, useState } from "react";

type Mode = "login" | "register";
type Registration = {
  fullName: string;
  username: string;
  birthDate: string;
  phone: string;
  email: string;
  sex: "M" | "F";
  password: string;
  confirmPassword: string;
  clubName: string;
  clubLocation: string;
  clubsServed: string[];
  residenceCity: string;
  residenceRegion: string;
  country: string;
};

const emptyRegistration: Registration = {
  fullName: "", username: "", birthDate: "", phone: "", email: "", sex: "M",
  password: "", confirmPassword: "", clubName: "", clubLocation: "",
  clubsServed: [""], residenceCity: "", residenceRegion: "", country: "",
};

function ageFromDate(value: string): number | null {
  if (!value) return null;
  const [year = 0, month = 0, day = 0] = value.split("-").map(Number);
  if (!year || !month || !day) return null;
  const today = new Date();
  let age = today.getUTCFullYear() - year;
  if (today.getUTCMonth() + 1 < month ||
      (today.getUTCMonth() + 1 === month && today.getUTCDate() < day)) age -= 1;
  return age;
}

function passwordIsValid(value: string): boolean {
  return value.length >= 8 && value.length <= 64 &&
    /[A-Z]/.test(value) && /[0-9]/.test(value) &&
    /[^\\p{L}\\p{N}\\s]/u.test(value) && !/\\p{Extended_Pictographic}/u.test(value);
}

export default function App() {
  const [mode, setMode] = useState<Mode>("login");
  const [step, setStep] = useState(1);
  const [form, setForm] = useState<Registration>(emptyRegistration);
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const age = useMemo(() => ageFromDate(form.birthDate), [form.birthDate]);
  const isGuide = age !== null && age >= 16;
  const category = age === null ? "" : isGuide ? "Guía Mayor" : age >= 10 ? "Conquistador" : "No elegible por edad";

  function update<K extends keyof Registration>(key: K, value: Registration[K]) {
    setForm(current => ({ ...current, [key]: value }));
  }

  function updateServedClub(index: number, value: string) {
    setForm(current => ({
      ...current,
      clubsServed: current.clubsServed.map((club, clubIndex) => clubIndex === index ? value : club),
    }));
  }

  function changeMode(next: Mode) {
    setMode(next);
    setStep(1);
    setMessage("");
    setError("");
  }

  async function submitLogin(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError(""); setMessage("");
    try {
      const response = await fetch("/v1/auth/login", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ identifier, password }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || "No fue posible iniciar sesión.");
      sessionStorage.setItem("eh_access_token", data.accessToken);
      setMessage("Sesión iniciada correctamente.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Error de conexión.");
    } finally { setBusy(false); }
  }

  async function submitRegistration(event: FormEvent) {
    event.preventDefault();
    if (step === 1) {
      if (form.password !== form.confirmPassword) { setError("Las contraseñas no coinciden."); return; }
      if (!passwordIsValid(form.password)) { setError("La contraseña debe tener 8–64 caracteres, una mayúscula, un número y un símbolo. No se aceptan emojis."); return; }
      if (age === null || age < 10) { setError("La edad mínima para registrarse es 10 años."); return; }
      setError(""); setStep(2); return;
    }
    const servedClubs = form.clubsServed.map(club => club.trim()).filter(Boolean);
    if (isGuide && servedClubs.length === 0) { setError("Indica al menos un Club de Conquistadores que atiendes."); return; }
    setBusy(true); setError(""); setMessage("");
    try {
      const response = await fetch("/v1/auth/register", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({
          fullName: form.fullName, username: form.username, birthDate: form.birthDate,
          phone: form.phone, email: form.email, sex: form.sex, password: form.password,
          ...(isGuide
            ? { clubsServed: servedClubs, residenceCity: form.residenceCity, residenceRegion: form.residenceRegion }
            : { clubName: form.clubName, clubLocation: form.clubLocation }),
          country: form.country,
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || "No fue posible enviar la solicitud.");
      setStep(3);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Error de conexión.");
    } finally { setBusy(false); }
  }

  return (
    <main className="page-shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="ELITE HERALDS inicio">
          <span className="brand-mark">EH</span>
          <span>ELITE <b>HERALDS</b></span>
        </a>
        <span className="topbar-note">Plataforma institucional</span>
      </header>
      <section className="hero">
        <div className="hero-copy">
          <p className="eyebrow">GESTIÓN · FORMACIÓN · IDENTIDAD</p>
          <h1>Una plataforma.<br /><span>Una comunidad.</span></h1>
          <p className="hero-description">El espacio digital para organizar, acompañar y dar seguimiento al desarrollo de Conquistadores y Guías Mayores.</p>
          <div className="hero-line" />
          <p className="hero-footnote">Acceso institucional para usuarios registrados y autorizados.</p>
        </div>
        <section className="auth-card" aria-label="Acceso a la plataforma">
          {step !== 3 && (
            <div className="mode-switch">
              <button className={mode === "login" ? "selected" : ""} onClick={() => changeMode("login")} type="button">Iniciar sesión</button>
              <button className={mode === "register" ? "selected" : ""} onClick={() => changeMode("register")} type="button">Crear cuenta</button>
            </div>
          )}
          {mode === "login" && step !== 3 ? (
            <form onSubmit={submitLogin}>
              <p className="eyebrow">BIENVENIDO</p><h2>Accede a tu cuenta</h2>
              <label>Usuario, correo, teléfono o nombre completo<input required value={identifier} onChange={e => setIdentifier(e.target.value)} autoComplete="username" /></label>
              <label>Contraseña<input required type={showPassword ? "text" : "password"} value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" /></label>
              <label className="check-label"><input type="checkbox" checked={showPassword} onChange={e => setShowPassword(e.target.checked)} /> Mostrar contraseña</label>
              <button className="primary-button" disabled={busy}>{busy ? "Validando…" : "Entrar"}</button>
            </form>
          ) : step === 3 ? (
            <div className="success-panel"><div className="success-icon">✓</div><p className="eyebrow">SOLICITUD RECIBIDA</p><h2>Registro enviado</h2><p>Tu cuenta queda pendiente de revisión y aprobación por la autoridad correspondiente. La verificación del correo se solicitará después de la aprobación.</p><button className="primary-button" onClick={() => { setForm(emptyRegistration); setStep(1); changeMode("login"); }}>Volver al acceso</button></div>
          ) : (
            <form onSubmit={submitRegistration}>
              <p className="eyebrow">REGISTRO · PASO {step} DE 2</p>
              <h2>{step === 1 ? "Crea tu cuenta" : isGuide ? "Datos de Guía Mayor" : "Información del Club"}</h2>
              {step === 1 ? <>
                <label>Nombre completo<input required value={form.fullName} onChange={e => update("fullName", e.target.value)} /></label>
                <label>Nombre de usuario<input required minLength={3} value={form.username} onChange={e => update("username", e.target.value)} autoComplete="username" /></label>
                <label>Fecha de nacimiento<input required type="date" value={form.birthDate} onChange={e => update("birthDate", e.target.value)} /></label>
                {age !== null && <p className="category-hint">Edad calculada: {age} · Categoría: {category}</p>}
                <label>Teléfono<input required type="tel" value={form.phone} onChange={e => update("phone", e.target.value)} /></label>
                <label>Correo electrónico<input required type="email" value={form.email} onChange={e => update("email", e.target.value)} /></label>
                <label>Sexo<select value={form.sex} onChange={e => update("sex", e.target.value as "M" | "F")}><option value="M">Masculino</option><option value="F">Femenino</option></select></label>
                <label>Contraseña<input required type={showPassword ? "text" : "password"} value={form.password} onChange={e => update("password", e.target.value)} autoComplete="new-password" /></label>
                <label>Confirmar contraseña<input required type={showPassword ? "text" : "password"} value={form.confirmPassword} onChange={e => update("confirmPassword", e.target.value)} autoComplete="new-password" /></label>
                <label className="check-label"><input type="checkbox" checked={showPassword} onChange={e => setShowPassword(e.target.checked)} /> Mostrar contraseñas</label>
                <button className="primary-button">Continuar</button>
              </> : isGuide ? <>
                <p className="category-hint">Como Guía Mayor puedes atender más de un Club. La categoría se determina automáticamente por tu fecha de nacimiento.</p>
                <label>Ciudad de residencia<input required value={form.residenceCity} onChange={e => update("residenceCity", e.target.value)} /></label>
                <label>Provincia / Estado<input required value={form.residenceRegion} onChange={e => update("residenceRegion", e.target.value)} /></label>
                <label>País<input required value={form.country} onChange={e => update("country", e.target.value)} /></label>
                <div className="served-clubs">
                  <p className="field-heading">Clubes de Conquistadores que atiendes</p>
                  {form.clubsServed.map((club, index) => (
                    <div className="club-input-row" key={index}>
                      <input aria-label={`Club atendido ${index + 1}`} required={index === 0} placeholder={`Nombre del Club ${index + 1}`} value={club} onChange={e => updateServedClub(index, e.target.value)} />
                      {form.clubsServed.length > 1 && <button type="button" className="remove-club" aria-label="Quitar Club" onClick={() => update("clubsServed", form.clubsServed.filter((_, i) => i !== index))}>×</button>}
                    </div>
                  ))}
                  <button type="button" className="add-club" onClick={() => update("clubsServed", [...form.clubsServed, ""])}>+ Agregar otro Club</button>
                </div>
                <div className="button-row"><button className="secondary-button" type="button" onClick={() => { setStep(1); setError(""); }}>Atrás</button><button className="primary-button" disabled={busy}>{busy ? "Enviando…" : "Enviar solicitud"}</button></div>
              </> : <>
                <label>Nombre del Club<input required value={form.clubName} onChange={e => update("clubName", e.target.value)} /></label>
                <label>Lugar de residencia del Club<input required value={form.clubLocation} onChange={e => update("clubLocation", e.target.value)} /></label>
                <label>País<input required value={form.country} onChange={e => update("country", e.target.value)} /></label>
                <div className="button-row"><button className="secondary-button" type="button" onClick={() => { setStep(1); setError(""); }}>Atrás</button><button className="primary-button" disabled={busy}>{busy ? "Enviando…" : "Enviar solicitud"}</button></div>
              </>}
            </form>
          )}
          {error && <p className="form-message error" role="alert">{error}</p>}
          {message && <p className="form-message success" role="status">{message}</p>}
          <p className="card-legal">El registro no concede acceso inmediato. Todas las solicitudes están sujetas a revisión.</p>
        </section>
      </section>
      <footer><span>ELITE HERALDS</span><span>Plataforma de gestión institucional</span></footer>
    </main>
  );
}
