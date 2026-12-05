/* Per-Server SSL Cipher & Optimize Inspector — Option A ("Cipher Mini-Window"). */
var CipherInspectDialog = (new function($)
{
	'use strict';
	var initialized = false, visible = false, pending = false;
	var currentMultiId = 0, jobId = '', timer = null;
	var state = null, selectedSuite = '', userPickedSuite = false;

	function stopTimer()
	{
		if (timer !== null) clearTimeout(timer);
		timer = null;
	}

	function cancelActiveJob()
	{
		stopTimer();
		if (jobId && state && (state.State === 'measuring' || state.State === 'probing'))
		{
			var cancelId = jobId;
			RPC.call('tlscipherinspectcancel', [cancelId], function() {}, function() {}, { timeout: 5000 });
		}
		jobId = '';
	}

	function formatSpeed(bps)
	{
		if (typeof bps !== 'number' || !isFinite(bps) || bps <= 0) return 'Unmeasured';
		if (bps >= 1e9) return (bps / 1e9).toFixed(2) + ' GB/s';
		return (bps / 1e6).toFixed(0) + ' MB/s';
	}

	function certSummary(r)
	{
		if (!r || !r.CertSubject) return 'Awaiting certificate';
		var parts = [r.CertSubject];
		if (r.CertIssuer) parts.push(r.CertIssuer);
		if (typeof r.CertValidDays === 'number') parts.push('valid ' + r.CertValidDays + 'd');
		parts.push(r.SniOk ? 'SNI OK' : 'SNI check');
		return parts.join(' \u00b7 ');
	}

	function activeModeAndCipher()
	{
		if (!currentMultiId || typeof Config === 'undefined') return { mode: 'auto', cipher: '' };
		var ctx = Config.getServerInspectContext(currentMultiId);
		if (!ctx) return { mode: 'auto', cipher: '' };
		return { mode: ctx.cipher ? 'pinned' : 'auto', cipher: ctx.cipher || '' };
	}

	function startInspect(forceRebench)
	{
		if (pending || !currentMultiId || typeof Config === 'undefined') return;
		var ctx = Config.getServerInspectContext(currentMultiId);
		if (!ctx) return;
		if (!ctx.host)
		{
			state = { Available: true, State: 'failed', Message: 'Enter a server Host before inspecting ciphers.', Suites: [] };
			render();
			return;
		}
		if (!ctx.encryption)
		{
			state = { Available: true, State: 'failed', Message: 'Enable Encryption (TLS/SSL) on this server to inspect TLS ciphers.', Suites: [] };
			render();
			return;
		}
		cancelActiveJob();
		pending = true;
		if (forceRebench) userPickedSuite = false;
		var targetIp = ctx.address || ctx.activeIp || '';
		state = {
			Available: true, JobID: '', State: 'measuring',
			Message: 'Starting TLS cipher inspection on ' + ctx.host + ':' + ctx.port + '\u2026',
			Host: ctx.host, Port: ctx.port, CpuLabel: state && state.CpuLabel ? state.CpuLabel : '',
			EndpointIP: targetIp, CertSubject: '', CertIssuer: '', CertValidDays: null, SniOk: false,
			RecommendedCipher: '', CompletedProbes: 0, TotalProbes: 0, Suites: []
		};
		render();

		RPC.call('tlscipherinspectstart', [
			ctx.host, ctx.port, ctx.ipVersion || 'auto', ctx.certVerif || 'strict',
			ctx.username || '', ctx.password || '', targetIp, !!forceRebench
		], function(res)
		{
			pending = false;
			state = res;
			jobId = res.JobID || '';
			if (!userPickedSuite)
			{
				if (ctx.cipher) selectedSuite = ctx.cipher;
				else if (res.RecommendedCipher) selectedSuite = res.RecommendedCipher;
			}
			if (res.State === 'completed')
			{
				syncInlineStripFromState(res);
			}
			render();
			schedulePoll();
		}, function(msg, res)
		{
			pending = false;
			state = {
				Available: true, State: 'failed',
				Message: res && res.error ? res.error.message : String(msg),
				Host: ctx.host, Port: ctx.port, Suites: []
			};
			render();
		}, { timeout: 15000 });
	}

	function schedulePoll()
	{
		stopTimer();
		if (!visible || !state || (state.State !== 'measuring' && state.State !== 'probing') || !jobId)
		{
			return;
		}
		timer = setTimeout(function()
		{
			RPC.call('tlscipherinspectstatus', [jobId], function(res)
			{
				if (!visible) return;
				state = res;
				if (res.State === 'completed')
				{
					var active = activeModeAndCipher();
					if (!userPickedSuite && active.mode === 'auto' && res.RecommendedCipher)
					{
						selectedSuite = res.RecommendedCipher;
					}
					syncInlineStripFromState(res);
				}
				render();
				schedulePoll();
			}, function()
			{
				stopTimer();
			}, { timeout: 10000 });
		}, 400);
	}

	function syncInlineStripFromState(res)
	{
		if (!currentMultiId || typeof Config === 'undefined' || !Config.updateCipherStrip) return;
		var active = activeModeAndCipher();
		var targetName = active.mode === 'pinned' ? active.cipher : (res.RecommendedCipher || '');
		var sObj = (res.Suites || []).find(function(x) { return x.Name === targetName; }) || (res.Suites || [])[0];
		Config.updateCipherStrip(currentMultiId, {
			protocol: sObj ? sObj.Protocol : '',
			speedText: sObj && sObj.LocalBytesPerSec ? formatSpeed(sObj.LocalBytesPerSec) + ' local (' + sObj.HwAccel + ')' : '',
			hsText: sObj && sObj.HandshakeMs ? sObj.HandshakeMs.toFixed(1) + ' ms handshake' : '',
			cpuText: sObj && sObj.EstCpuAt1GbpsPct ? '~' + sObj.EstCpuAt1GbpsPct + '% CPU @ 1 Gbps' : '',
			certText: res.CertSubject ? certSummary(res) : '',
			recommended: res.RecommendedCipher || ''
		});
	}

	function render()
	{
		var r = state || { State: 'idle', Suites: [] };
		var suites = Array.isArray(r.Suites) ? r.Suites : [];
		var active = activeModeAndCipher();
		var isProbing = r.State === 'measuring' || r.State === 'probing';
		var effectiveCipher = active.mode === 'pinned' ? active.cipher : (r.RecommendedCipher || (suites[0] && suites[0].Name) || '');

		if (!selectedSuite || (suites.length && !suites.some(function(s) { return s.Name === selectedSuite; })))
		{
			selectedSuite = effectiveCipher || (suites[0] && suites[0].Name) || '';
		}
		var sel = suites.find(function(s) { return s.Name === selectedSuite; }) || suites[0] || null;

		var dot = $('#ServerCipherDot')
			.removeClass('is-live is-warn is-bad is-pulse')
			.addClass(isProbing ? 'is-warn is-pulse' : (r.State === 'failed' ? 'is-bad' : 'is-live'));
		void dot;
		$('#ServerCipherTitle').text('TLS Cipher Inspector \u2014 ' + (r.Host || 'Server'));
		$('#ServerCipherCpu').text(r.CpuLabel ? '(' + r.CpuLabel + ')' : '');
		$('#ServerCipherMessage').text(r.Message || '').toggle(!!r.Message);

		$('#ServerCipherReprobeBtn')
			.prop('disabled', pending || isProbing)
			.text(isProbing ? 'Probing\u2026' : 'Re-run Optimize');
		$('#ServerCipherAutoBtn')
			.toggleClass('btn-primary', active.mode === 'auto');
		$('#ServerCipherPinBtn')
			.prop('disabled', !sel || sel.Supported !== true)
			.toggleClass('btn-primary', active.mode === 'pinned' && sel && active.cipher === sel.Name);

		// Suite dropdown
		var dd = $('#ServerCipherDropdown').empty();
		if (!suites.length)
		{
			dd.append($('<option value=""></option>').text(isProbing ? 'Enumerating TLS suites\u2026' : 'No suites available'));
		}
		suites.forEach(function(s)
		{
			var tag = s.Name === effectiveCipher ? (active.mode === 'auto' ? ' \u2605 Active (Auto)' : ' \u2605 Pinned') : '';
			var sup = s.Supported === true
				? formatSpeed(s.LocalBytesPerSec) + ' \u00b7 ' + (s.HandshakeMs ? s.HandshakeMs.toFixed(1) + ' ms' : 'OK')
				: (s.Supported === false ? 'Unsupported' : formatSpeed(s.LocalBytesPerSec) + ' \u00b7 pending');
			dd.append($('<option></option>')
				.attr('value', s.Name)
				.text(s.Name + ' (' + s.Protocol + ') \u2014 ' + sup + tag));
		});
		if (sel) dd.val(sel.Name);

		// 4 KPI Cards
		$('#ServerCipherKpiSpeed').text(sel ? formatSpeed(sel.LocalBytesPerSec) : '\u2014');
		$('#ServerCipherKpiAccel').text(sel ? 'Accel: ' + (sel.HwAccel || 'Software') : '\u2014');
		$('#ServerCipherKpiHs').text(
			!sel ? '\u2014' :
			sel.Supported === false ? 'Rejected' :
			sel.HandshakeMs ? sel.HandshakeMs.toFixed(1) + ' ms' : (isProbing ? 'Probing\u2026' : '\u2014')
		);
		$('#ServerCipherKpiKex').text(sel ? (sel.Protocol + ' \u00b7 KEX ' + (sel.KeyExchange || '\u2014')) : '\u2014');
		$('#ServerCipherKpiCpu').text(sel && sel.EstCpuAt1GbpsPct ? '~' + sel.EstCpuAt1GbpsPct + '% core' : '\u2014');
		$('#ServerCipherKpiGrade').text(sel ? 'Security grade ' + (sel.Grade || 'A') : '\u2014');
		$('#ServerCipherKpiTarget').text((r.EndpointIP || r.Host || '\u2014') + (r.Port ? ':' + r.Port : ''));
		$('#ServerCipherKpiCert').text(certSummary(r));

		// Probe table
		var tbody = $('#ServerCipherTable tbody').empty();
		var maxRate = suites.reduce(function(m, s) { return s.LocalBytesPerSec && s.LocalBytesPerSec > m ? s.LocalBytesPerSec : m; }, 1);
		suites.forEach(function(s)
		{
			var tr = $('<tr></tr>')
				.attr('data-pick-suite', s.Name)
				.toggleClass('is-selected', sel && s.Name === sel.Name)
				.toggleClass('is-rejected', s.Supported === false);

			var nameTd = $('<td class="mono"></td>').appendTo(tr);
			var top = $('<div class="cipher-inspect__name-row"></div>').appendTo(nameTd);
			$('<span></span>').text(s.Name).appendTo(top);
			if (s.Name === effectiveCipher)
			{
				$('<span class="cipher-inspect__badge"></span>').text(active.mode === 'auto' ? 'Auto' : 'Pinned').appendTo(top);
			}
			$('<div class="cipher-inspect__sub"></div>').text(s.Protocol + ' \u00b7 ' + (s.KeyExchange || '\u2014') + ' \u00b7 ' + s.HwAccel).appendTo(nameTd);

			var statusTd = $('<td></td>').appendTo(tr);
			if (s.Supported === true) $('<span class="is-good">Supported</span>').appendTo(statusTd);
			else if (s.Supported === false) $('<span class="is-bad">Rejected</span>').appendTo(statusTd);
			else $('<span class="is-warn mono">probing\u2026</span>').appendTo(statusTd);

			var rateTd = $('<td class="cipher-inspect__td-rate"></td>').appendTo(tr);
			$('<div class="mono"></div>').text(formatSpeed(s.LocalBytesPerSec)).appendTo(rateTd);
			var pct = s.LocalBytesPerSec ? Math.max(6, Math.min(100, (s.LocalBytesPerSec / maxRate) * 100)) : 0;
			var bar = $('<div class="cipher-inspect__bar"></div>').appendTo(rateTd);
			$('<div class="cipher-inspect__bar-fill"></div>')
				.toggleClass('is-dim', s.Supported === false)
				.css('width', pct + '%')
				.appendTo(bar);

			$('<td class="mono"></td>').text(s.HandshakeMs ? s.HandshakeMs.toFixed(1) + ' ms' : (s.Supported === null && isProbing ? '\u2026' : '\u2014')).appendTo(tr);
			$('<td class="mono"></td>').text(s.EstCpuAt1GbpsPct ? '~' + s.EstCpuAt1GbpsPct + '%' : '\u2014').appendTo(tr);
			tbody.append(tr);
		});
	}

	this.init = function()
	{
		if (initialized) return;
		initialized = true;
		$('#ServerCipherDialog').on('hidden', function()
		{
			visible = false;
			cancelActiveJob();
		});
		$('#ServerCipherDropdown').on('change', function()
		{
			userPickedSuite = true;
			selectedSuite = this.value;
			render();
		});
		$('#ServerCipherTable tbody').on('click', 'tr', function()
		{
			var name = $(this).attr('data-pick-suite');
			if (!name) return;
			userPickedSuite = true;
			selectedSuite = name;
			render();
		});
		$('#ServerCipherReprobeBtn').on('click', function()
		{
			startInspect(true);
		});
		$('#ServerCipherAutoBtn').on('click', function()
		{
			if (!currentMultiId || typeof Config === 'undefined') return;
			Config.setServerCipherValue(currentMultiId, '');
			if (state && state.RecommendedCipher) selectedSuite = state.RecommendedCipher;
			if (state) syncInlineStripFromState(state);
			render();
		});
		$('#ServerCipherPinBtn').on('click', function()
		{
			if (!currentMultiId || !selectedSuite || typeof Config === 'undefined') return;
			Config.setServerCipherValue(currentMultiId, selectedSuite);
			if (state) syncInlineStripFromState(state);
			render();
		});
	};

	this.showModal = function(multiid)
	{
		this.init();
		currentMultiId = multiid;
		visible = true;
		selectedSuite = '';
		userPickedSuite = false;
		var ctx = typeof Config !== 'undefined' ? Config.getServerInspectContext(multiid) : null;
		if (ctx && ctx.cipher) selectedSuite = ctx.cipher;
		$('#ServerCipherDialog').modal({ backdrop: 'static' });
		startInspect(false);
	};
}(jQuery));
