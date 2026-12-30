/* Shared helpers, database selector, theme toggle, command palette, password change, and GitHub-style change row renderer */

function sendAjaxRequest(url, method, data, callback) {
    $.ajax({
        url: url,
        method: method,
        data: data,
        dataType: 'json',
        success: function (json) { callback(json); },
        error: function (xhr) {
            let msg = xhr.statusText || "Request failed";
            if (xhr.responseJSON && xhr.responseJSON.objError && xhr.responseJSON.objError.length)
                msg = xhr.responseJSON.objError.join("\n");
            else if (xhr.responseText)
                msg = xhr.responseText.substring(0, 300);
            errorAlert(msg, "Error");
        }
    });
}

function sendJsonPost(url, payload, callback) {
    $.ajax({
        url: url,
        method: 'POST',
        data: JSON.stringify(payload),
        contentType: 'application/json; charset=utf-8',
        dataType: 'json',
        success: function (json) { callback(json); },
        error: function (xhr) {
            let msg = xhr.statusText || "Request failed";
            if (xhr.responseJSON && xhr.responseJSON.objError && xhr.responseJSON.objError.length)
                msg = xhr.responseJSON.objError.join("\n");
            errorAlert(msg, "Request failed");
        }
    });
}

function funToast(message, cls, title) {
    const id = 't' + Date.now() + Math.floor(Math.random() * 1000);
    const safe = $('<div>').text(message).html();
    const head = title ? `<div class="fw-bold mb-1">${$('<div>').text(title).html()}</div>` : "";
    const html = `<div id="${id}" class="toast align-items-center text-bg-${cls} border-0" role="alert">
                    <div class="d-flex"><div class="toast-body">${head}${safe}</div>
                    <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button></div></div>`;
    $('#toastHost').append(html);
    const el = document.getElementById(id);
    const t = new bootstrap.Toast(el, { delay: 5000 });
    el.addEventListener('hidden.bs.toast', () => el.remove());
    t.show();
}

function errorAlert(message, title) { funToast(message, 'danger', title || 'Error'); }
function successAlert(message) { funToast(message, 'success'); }

function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtNumber(n) {
    return Number(n || 0).toLocaleString();
}

function renderDiffBlocks(added, removed) {
    const total = added + removed;
    if (total === 0) return '<span class="diff-blocks">' + '<span class="diff-sq diff-sq-neu"></span>'.repeat(5) + '</span>';
    let addSq = Math.round((added / total) * 5);
    let delSq = Math.round((removed / total) * 5);
    if (added > 0 && addSq === 0) addSq = 1;
    if (removed > 0 && delSq === 0) delSq = 1;
    while (addSq + delSq > 5) {
        if (addSq >= delSq) addSq--;
        else delSq--;
    }
    const neuSq = Math.max(0, 5 - addSq - delSq);
    return `<span class="diff-blocks">` +
        `<span class="diff-sq diff-sq-add"></span>`.repeat(addSq) +
        `<span class="diff-sq diff-sq-del"></span>`.repeat(delSq) +
        `<span class="diff-sq diff-sq-neu"></span>`.repeat(neuSq) +
        `</span>`;
}

function openInspectPage(db, schema, name, auditId) {
    const url = `${basicurl}Audit/Inspect?db=${encodeURIComponent(db || funGetDatabase())}&schema=${encodeURIComponent(schema || 'dbo')}&name=${encodeURIComponent(name)}&auditId=${auditId || 0}`;
    window.location.href = url;
}

function renderChangeRowHtml(c) {
    const lostCls = c.isLostCode ? 'lost-row' : '';
    const actCls = c.actionLabel === 'Drop' ? 'action-drop'
        : (c.actionLabel === 'Create' ? 'action-create'
            : (c.actionLabel === 'Grant' || c.actionLabel === 'Deny' || c.actionLabel === 'Revoke' ? 'action-perm' : 'action-alter'));

    const who = c.personName ? escapeHtml(c.personName) : escapeHtml(c.loginName || 'unknown');
    const whoSub = c.personName && c.loginName ? `<div class="text-muted small">Login ${escapeHtml(c.loginName)}</div>` : '';
    const initial = (c.personName || c.loginName || '?').substring(0, 1).toUpperCase();

    let pills = '';
    if (c.isLostCode) pills += `<span class="danger-chip">${c.linesRemoved} lines of code removed</span>`;
    if (c.revertedFromVersion) pills += `<span class="danger-chip">Same as old version ${c.revertedFromVersion}</span>`;

    const ipLine = c.ipCategory ? `${escapeHtml(c.ipCategory)} ${escapeHtml(c.clientIp)}` : escapeHtml(c.clientIp);

    return `
    <div class="change-row ${lostCls}" onclick="openInspectPage('${escapeHtml(c.databaseName)}','${escapeHtml(c.schemaName)}','${escapeHtml(c.objectName)}',${c.auditId})">
        <div><span class="action-badge ${actCls}">${escapeHtml(c.actionLabel)}</span></div>
        <div>
            <div class="fw-semibold">${escapeHtml(c.schemaName)}.${escapeHtml(c.objectName)}</div>
            <div class="text-muted small">${escapeHtml(c.objectTypeLabel)} in ${escapeHtml(c.databaseName)}, version ${c.versionNumber}</div>
            ${pills ? `<div>${pills}</div>` : ''}
        </div>
        <div class="d-flex align-items-center gap-2">
            <span class="user-avatar" style="width:28px;height:28px;font-size:11px;">${escapeHtml(initial)}</span>
            <div>
                <div class="fw-medium">${who}</div>
                ${whoSub}
            </div>
        </div>
        <div>
            <div class="fw-semibold font-monospace small">${escapeHtml(c.hostName || '-')}</div>
            <div class="text-muted small">${ipLine}</div>
        </div>
        <div class="text-end">
            <div class="fw-medium">${escapeHtml(c.timeOnly || c.eventTime)}</div>
            <div class="small font-monospace">
                <span class="text-success">+${c.linesAdded}</span>
                <span class="text-danger ms-1">-${c.linesRemoved}</span>
                ${renderDiffBlocks(c.linesAdded, c.linesRemoved)}
            </div>
        </div>
    </div>`;
}

/* ------------------------------ Theme, Sidebar & Database Selector ------------------------------ */

const DB_KEY = 'dbspaudit.database';
const THEME_KEY = 'dbspaudit.theme';

function funGetDatabase() {
    return $('#ddlDatabase').val() || "";
}

function applyTheme(theme) {
    document.documentElement.setAttribute('data-bs-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
    const icon = $('#btnThemeToggle i');
    if (icon.length) {
        icon.attr('class', theme === 'dark' ? 'bi bi-moon-stars' : 'bi bi-sun');
    }
}

$(document).ready(function () {
    applyTheme(localStorage.getItem(THEME_KEY) || 'light');

    $('#btnThemeToggle').on('click', function () {
        const cur = document.documentElement.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(cur);
    });

    $('#btnSidebarToggle').on('click', function () {
        if (window.innerWidth < 992) $('body').toggleClass('sidebar-open-mobile');
        else $('body').toggleClass('sidebar-collapsed');
    });

    $('#btnUserMenu').on('click', function (e) {
        e.stopPropagation();
        $('#userPopover').toggleClass('show');
    });
    $(document).on('click', function (e) {
        if (!$(e.target).closest('.app-sidebar-footer').length)
            $('#userPopover').removeClass('show');
    });

    $('#btnOpenPwdModal').on('click', function () {
        $('#userPopover').removeClass('show');
        $('#pwdModalForm')[0].reset();
        bootstrap.Modal.getOrCreateInstance(document.getElementById('pwdModal')).show();
    });

    $('#pwdModalForm').on('submit', function (e) {
        e.preventDefault();
        sendAjaxRequest(`${basicurl}Account/ChangePasswordAjax`, 'POST', $(this).serialize(), function (json) {
            if (json.objError.length) { errorAlert(json.objError.join('\n')); return; }
            successAlert('Password updated successfully.');
            bootstrap.Modal.getOrCreateInstance(document.getElementById('pwdModal')).hide();
        });
    });

    // Ctrl+K Command Palette
    function openCmdPalette() {
        bootstrap.Modal.getOrCreateInstance(document.getElementById('cmdModal')).show();
        setTimeout(() => {
            $('#cmdInput').val('').focus();
            runCmdSearch('');
        }, 160);
    }

    $('#btnOpenCmd').on('click', openCmdPalette);
    $(document).on('keydown', function (e) {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            openCmdPalette();
        }
    });

    let cmdTimer;
    $('#cmdInput').on('input', function () {
        const q = $(this).val();
        clearTimeout(cmdTimer);
        cmdTimer = setTimeout(() => runCmdSearch(q), 150);
    });

    function runCmdSearch(q) {
        sendAjaxRequest(`${basicurl}Audit/GlobalSearch`, 'GET', { database: funGetDatabase(), q: q }, function (json) {
            const list = json.obj || [];
            const $host = $('#cmdResults').empty();
            if (!list.length) {
                $host.html('<div class="text-muted text-center py-4 small">No matching pages or SQL objects.</div>');
                return;
            }
            list.forEach(item => {
                $host.append(`
                <a href="${basicurl}${item.url.replace(/^\//, '')}" class="list-group-item list-group-item-action d-flex align-items-center justify-content-between py-2">
                    <div>
                        <div class="fw-semibold small">${escapeHtml(item.title)}</div>
                        <div class="text-muted" style="font-size:12px;">${escapeHtml(item.subtitle)}</div>
                    </div>
                    <span class="badge text-bg-light border">${escapeHtml(item.category)}</span>
                </a>`);
            });
        });
    }

    const $ddl = $('#ddlDatabase');
    if ($ddl.length > 0) {
        sendAjaxRequest(`${basicurl}Audit/GetDatabases`, 'GET', null, function (json) {
            if (json.objError.length > 0) {
                errorAlert(json.objError.join('\n'), 'Cannot load databases');
                return;
            }
            $ddl.empty();
            (json.obj || []).forEach(d => $ddl.append(new Option(d.name, d.name)));

            const saved = localStorage.getItem(DB_KEY);
            if (saved && $ddl.find(`option[value="${saved}"]`).length > 0)
                $ddl.val(saved);

            $(document).trigger('db:ready');
        });

        $ddl.on('change', function () {
            localStorage.setItem(DB_KEY, $ddl.val());
            $(document).trigger('db:changed');
        });
    }
});
