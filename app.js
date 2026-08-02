/**
 * Diffie-Hellman Key Exchange Interactive Simulator & Test Suite
 * Fully implemented using JavaScript BigInt for arbitrary-precision math.
 */

// Global State
const state = {
    currentStep: 0,
    p: 23n,
    g: 5n,
    a: 4n,
    b: 3n,
    A: 4n,
    B: 10n,
    Ka: 0n,
    Kb: 0n,
    isAnimating: false,
    autoTimer: null
};

// Math Helpers using BigInt
function powerMod(base, exp, mod) {
    let res = 1n;
    base = BigInt(base) % BigInt(mod);
    exp = BigInt(exp);
    mod = BigInt(mod);

    while (exp > 0n) {
        if (exp % 2n === 1n) {
            res = (res * base) % mod;
        }
        base = (base * base) % mod;
        exp /= 2n;
    }
    return res;
}

function isPrimeBigInt(n) {
    n = BigInt(n);
    if (n < 2n) return false;
    if (n === 2n || n === 3n) return true;
    if (n % 2n === 0n || n % 3n === 0n) return false;

    // Miller-Rabin test for large numbers or basic trial division for moderate
    if (n < 1000000n) {
        for (let i = 5n; i * i <= n; i += 6n) {
            if (n % i === 0n || n % (i + 2n) === 0n) return false;
        }
        return true;
    }
    // Simple deterministic bases for Miller-Rabin
    return millerRabinTest(n, 5);
}

function millerRabinTest(n, k = 5) {
    if (n <= 1n || n === 4n) return false;
    if (n <= 3n) return true;

    let d = n - 1n;
    while (d % 2n === 0n) {
        d /= 2n;
    }

    for (let i = 0; i < k; i++) {
        let a = 2n + BigInt(Math.floor(Math.random() * Number(n - 4n < 1000n ? n - 4n : 1000n)));
        let x = powerMod(a, d, n);

        if (x === 1n || x === n - 1n) continue;

        let composite = true;
        while (d !== n - 1n) {
            x = (x * x) % n;
            d *= 2n;
            if (x === n - 1n) {
                composite = false;
                break;
            }
        }
        if (composite) return false;
    }
    return true;
}

// Preset Data Configuration
const presets = {
    small: { p: "23", g: "5", a: "4", b: "3" },
    medium: { p: "997", g: "7", a: "123", b: "456" },
    standard: { p: "10007", g: "5", a: "888", b: "999" },
    large: { p: "104729", g: "3", a: "54321", b: "98765" },
    crypto64: { p: "18446744073709551557", g: "2", a: "123456789", b: "987654321" }
};

// DOM Initialization
document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initControls();
    initPresets();
    initMessagingDemo();
    initMitmDemo();
    initTestSuite();
    
    // Initial calculation update
    readInputsAndValidate();
});

// Tab Switcher
function initTabs() {
    const tabBtns = document.querySelectorAll(".tab-btn");
    const tabPanes = document.querySelectorAll(".tab-pane");

    tabBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            tabBtns.forEach(b => b.classList.remove("active"));
            tabPanes.forEach(p => p.classList.remove("active"));

            btn.classList.add("active");
            const targetPane = document.getElementById(btn.dataset.tab);
            if (targetPane) targetPane.classList.add("active");
        });
    });
}

// Presets Handler
function initPresets() {
    const select = document.getElementById("preset-select");
    select.addEventListener("change", (e) => {
        const val = e.target.value;
        if (val === "random") {
            generateRandomParams();
        } else if (presets[val]) {
            const data = presets[val];
            document.getElementById("input-p").value = data.p;
            document.getElementById("input-g").value = data.g;
            document.getElementById("input-a").value = data.a;
            document.getElementById("input-b").value = data.b;
            readInputsAndValidate();
            resetSimulationStage();
        }
    });
}

function generateRandomParams() {
    // List of known prime numbers
    const primes = [1009, 2003, 3001, 5003, 7001, 10007, 15013, 20011, 50021];
    const p = primes[Math.floor(Math.random() * primes.length)];
    const g = 2 + Math.floor(Math.random() * 7);
    const a = 10 + Math.floor(Math.random() * (p - 20));
    const b = 10 + Math.floor(Math.random() * (p - 20));

    document.getElementById("input-p").value = p.toString();
    document.getElementById("input-g").value = g.toString();
    document.getElementById("input-a").value = a.toString();
    document.getElementById("input-b").value = b.toString();

    readInputsAndValidate();
    resetSimulationStage();
}

// Control Event Listeners
function initControls() {
    ["input-p", "input-g", "input-a", "input-b"].forEach(id => {
        document.getElementById(id).addEventListener("input", () => {
            readInputsAndValidate();
            resetSimulationStage();
        });
    });

    document.getElementById("btn-run-step").addEventListener("click", runNextStep);
    document.getElementById("btn-run-auto").addEventListener("click", runAutoSimulation);
    document.getElementById("btn-reset").addEventListener("click", resetSimulationStage);
}

// Read Inputs & Validate Math
function readInputsAndValidate() {
    try {
        state.p = BigInt(document.getElementById("input-p").value.trim());
        state.g = BigInt(document.getElementById("input-g").value.trim());
        state.a = BigInt(document.getElementById("input-a").value.trim());
        state.b = BigInt(document.getElementById("input-b").value.trim());

        // Validate Primality
        const pIsPrime = isPrimeBigInt(state.p);
        const pStatusEl = document.getElementById("p-status");
        if (pIsPrime) {
            pStatusEl.innerHTML = `<i class="fa-solid fa-check-circle text-success"></i> Số nguyên tố hợp lệ`;
        } else {
            pStatusEl.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-danger"></i> Cảnh báo: p không phải số nguyên tố!`;
        }

        // Compute Public Keys
        state.A = powerMod(state.g, state.a, state.p);
        state.B = powerMod(state.g, state.b, state.p);

        // Compute Shared Secrets
        state.Ka = powerMod(state.B, state.a, state.p);
        state.Kb = powerMod(state.A, state.b, state.p);

        // Update Display Values
        document.getElementById("disp-alice-a").innerText = state.a.toString();
        document.getElementById("disp-bob-b").innerText = state.b.toString();

        document.getElementById("calc-alice-A").innerHTML = `${state.g}<sup>${state.a}</sup> mod ${state.p}`;
        document.getElementById("calc-bob-B").innerHTML = `${state.g}<sup>${state.b}</sup> mod ${state.p}`;

        document.getElementById("disp-alice-A").innerText = state.A.toString();
        document.getElementById("disp-bob-B").innerText = state.B.toString();

        document.getElementById("pkt-val-A").innerText = state.A.toString();
        document.getElementById("pkt-val-B").innerText = state.B.toString();

        // Update Messaging Demo Key badge
        document.getElementById("msg-demo-k").innerText = state.Ka.toString();

    } catch (err) {
        console.error("Input parse error:", err);
    }
}

// Simulation Stage Management
function resetSimulationStage() {
    state.currentStep = 0;
    if (state.autoTimer) clearInterval(state.autoTimer);

    document.getElementById("step-indicator").className = "badge badge-info";
    document.getElementById("step-indicator").innerText = "Sẵn sàng mô phỏng";

    document.getElementById("calc-alice-K").innerHTML = "---";
    document.getElementById("calc-bob-K").innerHTML = "---";
    document.getElementById("disp-alice-K").innerText = "?";
    document.getElementById("disp-bob-K").innerText = "?";

    const packetA = document.getElementById("packet-A");
    const packetB = document.getElementById("packet-B");
    packetA.className = "packet packet-alice";
    packetB.className = "packet packet-bob";

    const logBox = document.getElementById("log-box");
    logBox.innerHTML = `<div class="log-entry system"><i class="fa-solid fa-info-circle"></i> Đã đặt lại sơ đồ. Bắt đầu mô phỏng từng bước.</div>`;
}

function appendLog(msg, type = "step") {
    const logBox = document.getElementById("log-box");
    const div = document.createElement("div");
    div.className = `log-entry ${type}`;
    div.innerHTML = msg;
    logBox.appendChild(div);
    logBox.scrollTop = logBox.scrollHeight;
}

function runNextStep() {
    state.currentStep++;

    if (state.currentStep === 1) {
        document.getElementById("step-indicator").className = "badge badge-primary";
        document.getElementById("step-indicator").innerText = "Bước 1: Khởi tạo & Tính Khóa công khai";

        appendLog(`<strong>[Bước 1]</strong> Alice tính A = ${state.g}<sup>${state.a}</sup> mod ${state.p} = <strong>${state.A}</strong>`, "step");
        appendLog(`<strong>[Bước 1]</strong> Bob tính B = ${state.g}<sup>${state.b}</sup> mod ${state.p} = <strong>${state.B}</strong>`, "step");

    } else if (state.currentStep === 2) {
        document.getElementById("step-indicator").className = "badge badge-warning";
        document.getElementById("step-indicator").innerText = "Bước 2: Gửi Khóa công khai qua Kênh truyền";

        const packetA = document.getElementById("packet-A");
        const packetB = document.getElementById("packet-B");
        packetA.classList.add("anim-move-right");
        packetB.classList.add("anim-move-left");

        appendLog(`<strong>[Bước 2]</strong> Alice gửi khóa công khai A = ${state.A} sang Bob.`, "step");
        appendLog(`<strong>[Bước 2]</strong> Bob gửi khóa công khai B = ${state.B} sang Alice.`, "step");

    } else if (state.currentStep === 3) {
        document.getElementById("step-indicator").className = "badge badge-success";
        document.getElementById("step-indicator").innerText = "Bước 3: Tính Khóa bí mật chung (Shared Secret)";

        document.getElementById("calc-alice-K").innerHTML = `${state.B}<sup>${state.a}</sup> mod ${state.p}`;
        document.getElementById("calc-bob-K").innerHTML = `${state.A}<sup>${state.b}</sup> mod ${state.p}`;

        document.getElementById("disp-alice-K").innerText = state.Ka.toString();
        document.getElementById("disp-bob-K").innerText = state.Kb.toString();

        appendLog(`<strong>[Bước 3]</strong> Alice tính K<sub>A</sub> = B<sup>a</sup> mod p = ${state.B}<sup>${state.a}</sup> mod ${state.p} = <strong>${state.Ka}</strong>`, "step");
        appendLog(`<strong>[Bước 3]</strong> Bob tính K<sub>B</sub> = A<sup>b</sup> mod p = ${state.A}<sup>${state.b}</sup> mod ${state.p} = <strong>${state.Kb}</strong>`, "step");

        if (state.Ka === state.Kb) {
            appendLog(`<i class="fa-solid fa-circle-check"></i> <strong>XÁC NHẬN:</strong> Khóa chung K<sub>A</sub> = K<sub>B</sub> = ${state.Ka} trùng khớp 100%!`, "success");
        } else {
            appendLog(`<i class="fa-solid fa-triangle-exclamation"></i> <strong>LỖI:</strong> Khóa không trùng khớp!`, "warn");
        }
    } else {
        appendLog(`Quá trình mô phỏng đã hoàn thành. Nhấn 'Đặt lại' để chạy lại.`, "system");
    }
}

function runAutoSimulation() {
    resetSimulationStage();
    let step = 0;
    state.autoTimer = setInterval(() => {
        step++;
        runNextStep();
        if (step >= 3) {
            clearInterval(state.autoTimer);
        }
    }, 1200);
}

// Messaging Demo (XOR Stream Cipher using Key K)
function initMessagingDemo() {
    document.getElementById("btn-encrypt-send").addEventListener("click", () => {
        const plainText = document.getElementById("plain-text-input").value;
        const key = state.Ka;

        if (!plainText) return;

        // XOR Encryption
        const cipherHexArray = [];
        for (let i = 0; i < plainText.length; i++) {
            const charCode = plainText.charCodeAt(i);
            const keyByte = Number(key % 256n);
            const cipherByte = charCode ^ keyByte;
            cipherHexArray.push(cipherByte.toString(16).padStart(2, '0'));
        }

        const cipherText = cipherHexArray.join(' ');
        document.getElementById("disp-ciphertext").innerText = cipherText;

        // Decryption by Bob
        const decryptedChars = [];
        for (let i = 0; i < cipherHexArray.length; i++) {
            const cipherByte = parseInt(cipherHexArray[i], 16);
            const keyByte = Number(state.Kb % 256n);
            const origChar = String.fromCharCode(cipherByte ^ keyByte);
            decryptedChars.push(origChar);
        }
        const decryptedText = decryptedChars.join('');
        document.getElementById("disp-decrypted").innerText = decryptedText;

        const matchBadge = document.getElementById("msg-match-status");
        if (decryptedText === plainText) {
            matchBadge.className = "match-badge text-success";
            matchBadge.innerHTML = `<i class="fa-solid fa-shield-check"></i> Giải mã thành công! Thông điệp bảo mật nguyên vẹn.`;
        }
    });
}

// MITM Demo
function initMitmDemo() {
    const btnRun = document.getElementById("btn-run-mitm");
    const inputE1 = document.getElementById("input-e1");
    const inputE2 = document.getElementById("input-e2");

    const updateDisplay = () => {
        const p = state.p;
        const g = state.g;
        const a = state.a;
        const b = state.b;

        const e1 = BigInt(inputE1.value || "2");
        const e2 = BigInt(inputE2.value || "3");

        const A = powerMod(g, a, p);
        const B = powerMod(g, b, p);

        const E1 = powerMod(g, e1, p);
        const E2 = powerMod(g, e2, p);

        document.getElementById("mitm-disp-a").innerText = a.toString();
        document.getElementById("mitm-disp-b").innerText = b.toString();
        document.getElementById("mitm-disp-A").innerText = A.toString();
        document.getElementById("mitm-disp-B").innerText = B.toString();
        document.getElementById("mitm-disp-E1").innerText = E1.toString();
        document.getElementById("mitm-disp-E2").innerText = E2.toString();
    };

    if (inputE1) inputE1.addEventListener("input", updateDisplay);
    if (inputE2) inputE2.addEventListener("input", updateDisplay);

    btnRun.addEventListener("click", () => {
        const p = state.p;
        const g = state.g;
        const a = state.a;
        const b = state.b;

        const e1 = BigInt(inputE1.value || "2");
        const e2 = BigInt(inputE2.value || "3");

        const A = powerMod(g, a, p);
        const B = powerMod(g, b, p);

        const E1 = powerMod(g, e1, p);
        const E2 = powerMod(g, e2, p);

        // Shared keys established with attacker Eve
        const K_Alice_Eve = powerMod(E2, a, p); // Alice thinks she's sharing with Bob
        const K_Eve_Alice = powerMod(A, e2, p); // Eve calculates Alice's key

        const K_Bob_Eve = powerMod(E1, b, p);   // Bob thinks he's sharing with Alice
        const K_Eve_Bob = powerMod(B, e1, p);   // Eve calculates Bob's key

        document.getElementById("mitm-k-alice").innerText = K_Alice_Eve.toString();
        document.getElementById("mitm-k-bob").innerText = K_Bob_Eve.toString();

        updateDisplay();

        const log = document.getElementById("mitm-log");
        log.innerHTML = `
            <div class="log-entry system"><strong>[CẤU HÌNH THAM SỐ]</strong> p = ${p}, g = ${g} | Alice (a = ${a}), Bob (b = ${b}), Eve (e₁ = ${e1}, e₂ = ${e2})</div>
            <div class="log-entry step"><strong>1. Khóa công khai gốc:</strong> Alice gửi A = ${g}<sup>${a}</sup> mod ${p} = <strong>${A}</strong>. Bob gửi B = ${g}<sup>${b}</sup> mod ${p} = <strong>${B}</strong>.</div>
            <div class="log-entry warn"><i class="fa-solid fa-user-ninja"></i> <strong>2. Eve can thiệp:</strong> 
                <br>• Chặn A = ${A}, thay bằng E₁ = ${g}<sup>${e1}</sup> mod ${p} = <strong>${E1}</strong> gửi sang cho Bob.
                <br>• Chặn B = ${B}, thay bằng E₂ = ${g}<sup>${e2}</sup> mod ${p} = <strong>${E2}</strong> gửi sang cho Alice.
            </div>
            <div class="log-entry step"><strong>3. Alice & Eve tính khóa chung K<sub>A-E</sub> (Tính tay cực dễ):</strong>
                <br>• Alice tính: K<sub>Alice</sub> = E₂<sup>a</sup> mod p = ${E2}<sup>${a}</sup> mod ${p} = <strong>${K_Alice_Eve}</strong>
                <br>• Eve tính: K<sub>Eve</sub> = A<sup>e₂</sup> mod p = ${A}<sup>${e2}</sup> mod ${p} = ${A ** e2} mod ${p} = <strong>${K_Eve_Alice}</strong> ➔ Trùng khớp!
            </div>
            <div class="log-entry step"><strong>4. Bob & Eve tính khóa chung K<sub>B-E</sub> (Tính tay cực dễ):</strong>
                <br>• Bob tính: K<sub>Bob</sub> = E₁<sup>b</sup> mod p = ${E1}<sup>${b}</sup> mod ${p} = ${E1 ** b} mod ${p} = <strong>${K_Bob_Eve}</strong>
                <br>• Eve tính: K<sub>Eve</sub> = B<sup>e₁</sup> mod p = ${B}<sup>${e1}</sup> mod ${p} = ${B ** e1} mod ${p} = <strong>${K_Eve_Bob}</strong> ➔ Trùng khớp!
            </div>
            <div class="log-entry success"><i class="fa-solid fa-triangle-exclamation"></i> <strong>KẾT QUẢ TẤN CÔNG MITM:</strong> Alice dùng K = ${K_Alice_Eve}, Bob dùng K = ${K_Bob_Eve}. Eve nắm cả 2 khóa nên có thể đọc, giải mã và chỉnh sửa mọi thông điệp mà Alice & Bob gửi cho nhau mà 2 bên không hề hay biết!</div>
        `;
    });
}

// Section 5 Test Suite Implementation
const testCases = [
    { desc: "Số nhỏ (Tính tay)", p: "23", g: "5", a: "4", b: "3" },
    { desc: "Số nguyên tố vừa", p: "997", g: "7", a: "123", b: "456" },
    { desc: "Số nguyên tố 5 chữ số", p: "10007", g: "5", a: "888", b: "999" },
    { desc: "Số nguyên tố 6 chữ số", p: "104729", g: "3", a: "54321", b: "98765" },
    { desc: "Số nguyên tố 64-bit", p: "18446744073709551557", g: "2", a: "123456789", b: "987654321" }
];

function initTestSuite() {
    document.getElementById("btn-run-all-tests").addEventListener("click", runTestSuite);
    document.getElementById("btn-copy-markdown").addEventListener("click", copyMarkdownTable);
    runTestSuite(); // auto-run on load
}

function runTestSuite() {
    const tbody = document.getElementById("test-table-body");
    tbody.innerHTML = "";

    let markdownText = `| STT | Mô tả bộ Test | p (Số nguyên tố) | g (Căn) | a (Alice) | b (Bob) | A (Public Alice) | B (Public Bob) | K_A | K_B | Kết quả |\n`;
    markdownText += `|---|---|---|---|---|---|---|---|---|---|---|\n`;

    testCases.forEach((tc, idx) => {
        const p = BigInt(tc.p);
        const g = BigInt(tc.g);
        const a = BigInt(tc.a);
        const b = BigInt(tc.b);

        const A = powerMod(g, a, p);
        const B = powerMod(g, b, p);

        const Ka = powerMod(B, a, p);
        const Kb = powerMod(A, b, p);

        const isMatch = (Ka === Kb);
        const statusStr = isMatch ? "PASSED" : "FAILED";
        const badgeClass = isMatch ? "badge-success" : "badge-danger";

        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${idx + 1}</td>
            <td>${tc.desc}</td>
            <td>${p.toString()}</td>
            <td>${g.toString()}</td>
            <td>${a.toString()}</td>
            <td>${b.toString()}</td>
            <td>${A.toString()}</td>
            <td>${B.toString()}</td>
            <td>${Ka.toString()}</td>
            <td>${Kb.toString()}</td>
            <td><span class="badge ${badgeClass}">${statusStr}</span></td>
        `;
        tbody.appendChild(tr);

        markdownText += `| ${idx + 1} | ${tc.desc} | ${p} | ${g} | ${a} | ${b} | ${A} | ${B} | ${Ka} | ${Kb} | **${statusStr}** |\n`;
    });

    document.getElementById("markdown-output").value = markdownText;
}

function copyMarkdownTable() {
    const textarea = document.getElementById("markdown-output");
    textarea.select();
    document.execCommand("copy");

    const toast = document.getElementById("copy-toast");
    toast.classList.add("show");
    setTimeout(() => toast.classList.remove("show"), 2500);
}
