"""
app.py
------
Streamlit user interface for the CyberShield Password Strength Analyzer.

Design & Security Notes:
- Modern dark cybersecurity dashboard with responsive cards and visual meters.
- All analysis and password generation happen strictly in local memory.
- Passwords are never written to disk, logged, or sent to external servers.
- Raw passwords are never interpolated into error messages or HTML logs.
"""

from __future__ import annotations

import html
import streamlit as st

from password_checker import (
    MAX_PASSWORD_LENGTH,
    ZXCVBN_AVAILABLE,
    PasswordAnalysis,
    analyze_password,
)
from password_generator import generate_secure_password

# Page setup must be the first Streamlit command in the script.
st.set_page_config(
    page_title="CyberShield | Password Strength Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Color palette mapped to each password strength classification.
STRENGTH_STYLES: dict[str, dict[str, str]] = {
    "Very Weak": {
        "color": "#ef4444",
        "bg": "rgba(239, 68, 68, 0.14)",
        "border": "rgba(239, 68, 68, 0.45)",
        "summary": "Critically exposed — can be guessed or cracked almost immediately.",
    },
    "Weak": {
        "color": "#f97316",
        "bg": "rgba(249, 115, 22, 0.14)",
        "border": "rgba(249, 115, 22, 0.45)",
        "summary": "Low resistance — vulnerable to dictionary and automated attacks.",
    },
    "Medium": {
        "color": "#eab308",
        "bg": "rgba(234, 179, 8, 0.14)",
        "border": "rgba(234, 179, 8, 0.45)",
        "summary": "Moderate protection — lengthen and diversify for sensitive accounts.",
    },
    "Strong": {
        "color": "#06b6d4",
        "bg": "rgba(6, 182, 212, 0.14)",
        "border": "rgba(6, 182, 212, 0.45)",
        "summary": "Solid defense — resists common dictionary and brute-force attempts.",
    },
    "Very Strong": {
        "color": "#10b981",
        "bg": "rgba(16, 185, 129, 0.14)",
        "border": "rgba(16, 185, 129, 0.45)",
        "summary": "High entropy & complexity — strong protection against offline guessing.",
    },
}


def _inject_custom_css() -> None:
    """Inject modern dark cybersecurity theme styling."""
    st.markdown(
        """
        <style>
        /* Main application background */
        .stApp {
            background: radial-gradient(circle at 12% 10%, rgba(6, 182, 212, 0.10), transparent 38%),
                        radial-gradient(circle at 88% 15%, rgba(16, 185, 129, 0.08), transparent 36%),
                        #070b14;
            color: #e2e8f0;
        }

        .block-container {
            max-width: 1120px;
            padding-top: 1.75rem;
            padding-bottom: 2.5rem;
        }

        /* Hero Header */
        .hero-card {
            background: linear-gradient(135deg, rgba(17, 24, 39, 0.94), rgba(15, 23, 42, 0.92));
            border: 1px solid rgba(56, 189, 248, 0.25);
            border-radius: 16px;
            padding: 1.5rem 1.75rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
        }

        .hero-title {
            font-size: 1.85rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: #f8fafc;
            margin: 0 0 0.35rem 0;
        }

        .hero-subtitle {
            color: #94a3b8;
            font-size: 0.98rem;
            margin: 0 0 0.9rem 0;
        }

        .pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }

        .security-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.28rem 0.72rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            background: rgba(6, 182, 212, 0.12);
            border: 1px solid rgba(6, 182, 212, 0.32);
            color: #67e8f9;
        }

        .security-pill.emerald {
            background: rgba(16, 185, 129, 0.12);
            border-color: rgba(16, 185, 129, 0.32);
            color: #6ee7b7;
        }

        /* Generic cyber card */
        .cyber-card {
            background: rgba(17, 24, 39, 0.88);
            border: 1px solid rgba(148, 163, 184, 0.16);
            border-radius: 14px;
            padding: 1.25rem 1.35rem;
            margin-bottom: 1rem;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.30);
        }

        .section-heading {
            font-size: 1.05rem;
            font-weight: 700;
            color: #f1f5f9;
            margin: 0 0 0.85rem 0;
            display: flex;
            align-items: center;
            gap: 0.45rem;
        }

        /* Strength Meter */
        .meter-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 0.85rem;
        }

        .strength-badge {
            display: inline-block;
            padding: 0.35rem 0.9rem;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.92rem;
            letter-spacing: 0.02em;
        }

        .score-readout {
            font-size: 1.45rem;
            font-weight: 800;
            color: #f8fafc;
            font-variant-numeric: tabular-nums;
        }

        .meter-track {
            width: 100%;
            height: 14px;
            background: #1e293b;
            border-radius: 999px;
            overflow: hidden;
            border: 1px solid rgba(148, 163, 184, 0.2);
            margin-bottom: 0.65rem;
        }

        .meter-fill {
            height: 100%;
            border-radius: 999px;
            transition: width 0.35s ease, background-color 0.35s ease;
        }

        .meter-summary {
            color: #cbd5e1;
            font-size: 0.92rem;
            margin: 0;
        }

        /* Metric Grid */
        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 0.85rem;
            margin-bottom: 1rem;
        }

        .metric-tile {
            background: rgba(15, 23, 42, 0.92);
            border: 1px solid rgba(56, 189, 248, 0.16);
            border-radius: 12px;
            padding: 0.95rem 1.05rem;
        }

        .metric-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            margin-bottom: 0.3rem;
        }

        .metric-value {
            font-size: 1.15rem;
            font-weight: 700;
            color: #f8fafc;
            word-break: break-word;
        }

        /* Checklist items */
        .check-item {
            display: flex;
            align-items: flex-start;
            gap: 0.65rem;
            padding: 0.65rem 0.8rem;
            border-radius: 10px;
            margin-bottom: 0.55rem;
            border: 1px solid transparent;
        }

        .check-item.pass {
            background: rgba(16, 185, 129, 0.10);
            border-color: rgba(16, 185, 129, 0.28);
        }

        .check-item.fail {
            background: rgba(239, 68, 68, 0.08);
            border-color: rgba(239, 68, 68, 0.24);
        }

        .check-title {
            font-size: 0.9rem;
            font-weight: 600;
            color: #f1f5f9;
            margin: 0;
        }

        .check-detail {
            font-size: 0.8rem;
            color: #94a3b8;
            margin: 0.1rem 0 0 0;
        }

        /* Warning & Suggestion items */
        .warning-box {
            background: rgba(245, 158, 11, 0.11);
            border: 1px solid rgba(245, 158, 11, 0.38);
            border-radius: 10px;
            padding: 0.85rem 1rem;
            margin-bottom: 0.85rem;
            color: #fde68a;
            font-size: 0.88rem;
        }

        .suggestion-item {
            background: rgba(30, 41, 59, 0.65);
            border-left: 3px solid #06b6d4;
            border-radius: 0 8px 8px 0;
            padding: 0.6rem 0.85rem;
            margin-bottom: 0.55rem;
            color: #e2e8f0;
            font-size: 0.89rem;
        }

        /* Disclaimer Footer */
        .disclaimer-card {
            background: rgba(15, 23, 42, 0.82);
            border: 1px solid rgba(148, 163, 184, 0.22);
            border-radius: 12px;
            padding: 1rem 1.25rem;
            margin-top: 1.5rem;
            color: #94a3b8;
            font-size: 0.85rem;
            line-height: 1.55;
        }

        .disclaimer-card strong {
            color: #e2e8f0;
        }

        /* Input and button polish */
        div[data-testid="stTextInput"] input {
            background-color: #0f172a !important;
            border: 1px solid rgba(56, 189, 248, 0.32) !important;
            color: #f8fafc !important;
            border-radius: 10px !important;
        }

        div[data-testid="stTabs"] button[role="tab"] {
            font-weight: 600;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _clear_password_input() -> None:
    """Safely clear the analyzer password input from session state."""
    st.session_state["analyzer_password_input"] = ""


def _clear_generated_password() -> None:
    """Safely clear the generated password from session state."""
    st.session_state.pop("generated_password", None)


def _render_analysis_results(analysis: PasswordAnalysis, title: str = "Strength Evaluation") -> None:
    """Render visual meter, metrics, checklist, and suggestions for an analysis."""
    style = STRENGTH_STYLES[analysis.classification]
    safe_class = html.escape(analysis.classification)
    safe_summary = html.escape(style["summary"])
    safe_crack_time = html.escape(analysis.estimated_crack_time)
    safe_title = html.escape(title)

    # 1. Visual Strength Meter Card
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="section-heading">📊 {safe_title}</div>
            <div class="meter-header">
                <span class="strength-badge" style="color: {style['color']}; background: {style['bg']}; border: 1px solid {style['border']};">
                    {safe_class}
                </span>
                <span class="score-readout">{analysis.score} <span style="font-size:0.9rem; color:#94a3b8;">/ 100</span></span>
            </div>
            <div class="meter-track" role="progressbar" aria-valuenow="{analysis.score}" aria-valuemin="0" aria-valuemax="100">
                <div class="meter-fill" style="width: {analysis.score}%; background: {style['color']}; box-shadow: 0 0 14px {style['color']};"></div>
            </div>
            <p class="meter-summary">{safe_summary}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 2. Key Metrics Row
    zxcvbn_badge = (
        f"{analysis.zxcvbn_score} / 4"
        if analysis.used_zxcvbn and analysis.zxcvbn_score is not None
        else "Fallback Mode"
    )
    st.markdown(
        f"""
        <div class="metric-grid">
            <div class="metric-tile">
                <div class="metric-label">Length</div>
                <div class="metric-value">{analysis.length} chars</div>
            </div>
            <div class="metric-tile">
                <div class="metric-label">Estimated Entropy</div>
                <div class="metric-value">{analysis.entropy_bits:.1f} bits</div>
            </div>
            <div class="metric-tile">
                <div class="metric-label">Character Pool</div>
                <div class="metric-value">{analysis.pool_size} symbols</div>
            </div>
            <div class="metric-tile">
                <div class="metric-label">Offline Crack Estimate</div>
                <div class="metric-value">{safe_crack_time}</div>
            </div>
            <div class="metric-tile">
                <div class="metric-label">zxcvbn Rating</div>
                <div class="metric-value">{html.escape(zxcvbn_badge)}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 3. Checklist and Improvement Suggestions Columns
    left_col, right_col = st.columns(2, gap="medium")

    with left_col:
        checklist_html = ['<div class="cyber-card"><div class="section-heading">✅ Password Security Checklist</div>']
        for item in analysis.checklist:
            passed = bool(item["passed"])
            status_class = "pass" if passed else "fail"
            icon = "✅" if passed else "❌"
            label = html.escape(str(item["label"]))
            detail = html.escape(str(item["detail"]))
            checklist_html.append(
                f'<div class="check-item {status_class}">'
                f"<div>{icon}</div>"
                f'<div><p class="check-title">{label}</p>'
                f'<p class="check-detail">{detail}</p></div>'
                f"</div>"
            )
        checklist_html.append("</div>")
        st.markdown("".join(checklist_html), unsafe_allow_html=True)

    with right_col:
        tips_html = ['<div class="cyber-card"><div class="section-heading">💡 Security Recommendations</div>']
        if analysis.pattern_warnings:
            warnings_list = "".join(
                f"<li>{html.escape(warning)}</li>" for warning in analysis.pattern_warnings
            )
            tips_html.append(
                '<div class="warning-box">'
                "<strong>⚠️ Weaknesses Detected:</strong>"
                f'<ul style="margin: 0.4rem 0 0 1.1rem; padding: 0;">{warnings_list}</ul>'
                "</div>"
            )

        for tip in analysis.suggestions:
            tips_html.append(f'<div class="suggestion-item">{html.escape(tip)}</div>')

        tips_html.append("</div>")
        st.markdown("".join(tips_html), unsafe_allow_html=True)


def _render_analyzer_tab() -> None:
    """Render the interactive password analyzer view."""
    st.markdown(
        '<div class="cyber-card"><div class="section-heading">🔎 Evaluate a Password</div>'
        '<p style="color:#94a3b8; font-size:0.9rem; margin:0;">Enter any password below to inspect '
        "its length, character diversity, common-password exposure, and estimated entropy locally.</p></div>",
        unsafe_allow_html=True,
    )

    ctrl_col1, ctrl_col2, ctrl_col3 = st.columns([2, 2, 1])
    with ctrl_col1:
        show_password = st.toggle("👁️ Show password", value=False, key="analyzer_show_pw")
    with ctrl_col2:
        use_zxcvbn = st.toggle(
            "🧠 Use zxcvbn engine",
            value=ZXCVBN_AVAILABLE,
            disabled=not ZXCVBN_AVAILABLE,
            help=(
                "zxcvbn adds dictionary and spatial pattern estimation."
                if ZXCVBN_AVAILABLE
                else "Install the optional 'zxcvbn' package to enable this engine."
            ),
        )
    with ctrl_col3:
        st.button("Clear", on_click=_clear_password_input, use_container_width=True)

    password = st.text_input(
        "Password Input",
        type="default" if show_password else "password",
        key="analyzer_password_input",
        max_chars=MAX_PASSWORD_LENGTH,
        placeholder="Type or paste a password to analyze locally...",
        label_visibility="collapsed",
    )

    if not password:
        st.info(
            "Enter a password above and press **Enter** to view its strength score, "
            "security checklist, and tailored recommendations."
        )
        return

    try:
        analysis = analyze_password(password, use_zxcvbn=use_zxcvbn)
    except (TypeError, ValueError) as exc:
        # Error messages from analyze_password never contain the password value.
        st.error(f"Input validation error: {exc}")
        return

    _render_analysis_results(analysis)


def _render_generator_tab() -> None:
    """Render the cryptographically secure password generator view."""
    st.markdown(
        '<div class="cyber-card"><div class="section-heading">🔐 Cryptographically Secure Generator</div>'
        '<p style="color:#94a3b8; font-size:0.9rem; margin:0;">Generates unpredictable passwords '
        "using Python's OS-backed <code>secrets</code> module (CSPRNG).</p></div>",
        unsafe_allow_html=True,
    )

    opt_col1, opt_col2 = st.columns([1.2, 1.3], gap="large")
    with opt_col1:
        length = st.slider("Password Length", min_value=6, max_value=64, value=16, step=1)
        exclude_ambiguous = st.checkbox(
            "Exclude ambiguous characters (O, 0, I, l, 1)",
            value=False,
        )

    with opt_col2:
        use_uppercase = st.checkbox("Include Uppercase Letters (A–Z)", value=True)
        use_lowercase = st.checkbox("Include Lowercase Letters (a–z)", value=True)
        use_digits = st.checkbox("Include Numbers (0–9)", value=True)
        use_special = st.checkbox("Include Special Symbols (!@#$...)", value=True)

    btn_col1, btn_col2 = st.columns([2, 1])
    with btn_col1:
        generate_clicked = st.button(
            "⚡ Generate Secure Password", type="primary", use_container_width=True
        )
    with btn_col2:
        st.button(
            "Clear Generated",
            on_click=_clear_generated_password,
            use_container_width=True,
        )

    if generate_clicked:
        try:
            st.session_state["generated_password"] = generate_secure_password(
                length=length,
                use_uppercase=use_uppercase,
                use_lowercase=use_lowercase,
                use_digits=use_digits,
                use_special=use_special,
                exclude_ambiguous=exclude_ambiguous,
            )
        except ValueError as exc:
            st.error(f"Configuration error: {exc}")
            return

    generated = st.session_state.get("generated_password")
    if generated:
        reveal_generated = st.toggle(
            "👁️ Reveal generated password", value=True, key="generator_reveal_pw"
        )
        if reveal_generated:
            st.caption("Use the copy button in the top-right corner of the box below:")
            st.code(generated, language=None)
        else:
            st.code("•" * len(generated), language=None)

        try:
            gen_analysis = analyze_password(generated, use_zxcvbn=ZXCVBN_AVAILABLE)
            _render_analysis_results(gen_analysis, title="Generated Password Audit")
        except (TypeError, ValueError) as exc:
            st.error(f"Analysis error: {exc}")


def _render_education_tab() -> None:
    """Explain the scoring methodology and cybersecurity concepts clearly."""
    st.markdown(
        """
        <div class="cyber-card">
            <div class="section-heading">📘 How Password Strength Is Evaluated</div>
            <p style="color:#cbd5e1; font-size:0.93rem; line-height:1.6;">
                This analyzer evaluates passwords across four cybersecurity dimensions without
                ever storing or transmitting your input:
            </p>
            <ul style="color:#cbd5e1; font-size:0.92rem; line-height:1.7;">
                <li><strong>Length (up to 35 pts):</strong> Longer passwords exponentially increase brute-force search space. 12–16+ characters is recommended.</li>
                <li><strong>Character Diversity (up to 35 pts):</strong> Combining uppercase, lowercase, digits, and symbols expands the character pool size, while unique character ratio penalizes repetition.</li>
                <li><strong>Pattern &amp; Breach Resistance (up to 30 pts):</strong> Regular expressions detect repeated characters (<code>aaa</code>), sequences (<code>1234</code>, <code>abcd</code>), keyboard walks (<code>qwerty</code>), years, and common leaked passwords (including leetspeak variants like <code>P@ssw0rd</code>).</li>
                <li><strong>Entropy &amp; zxcvbn Estimation:</strong> Calculates theoretical entropy in bits (<code>length × log₂(pool)</code>) and optionally integrates Dropbox's <code>zxcvbn</code> estimator for realistic offline crack-time projections.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    """Application entry point."""
    _inject_custom_css()

    engine_label = "zxcvbn + Regex Engine" if ZXCVBN_AVAILABLE else "Regex + Entropy Engine"

    st.markdown(
        f"""
        <div class="hero-card">
            <h1 class="hero-title">🛡️ CyberShield Password Strength Analyzer</h1>
            <p class="hero-subtitle">
                Evaluate password resilience, uncover predictable patterns, and generate cryptographically secure credentials.
            </p>
            <div class="pill-row">
                <span class="security-pill emerald">🔒 100% Local In-Memory Analysis</span>
                <span class="security-pill">🚫 Zero Logging or Storage</span>
                <span class="security-pill">🌐 No External Network Calls</span>
                <span class="security-pill emerald">⚙️ {html.escape(engine_label)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_analyze, tab_generate, tab_learn = st.tabs(
        ["🔍 Password Analyzer", "🔐 Secure Generator", "📘 Scoring Methodology"]
    )

    with tab_analyze:
        _render_analyzer_tab()

    with tab_generate:
        _render_generator_tab()

    with tab_learn:
        _render_education_tab()

    st.markdown(
        """
        <div class="disclaimer-card">
            <strong>⚠️ Security Disclaimer:</strong> Password strength scores, entropy values, and
            crack-time estimates are <em>heuristic approximations</em>—they are <strong>not a guarantee</strong>
            against cyberattacks. Even a "Very Strong" password cannot protect an account if it is reused
            across websites, exposed via phishing or keyloggers, or leaked in a third-party data breach.
            Always use a <strong>unique password per account</strong>, store credentials in a trusted
            <strong>password manager</strong>, and enable <strong>Multi-Factor Authentication (MFA)</strong>.
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
