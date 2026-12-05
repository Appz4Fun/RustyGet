/* Multi-IP & Active Traceroute Inspector — Option B ("Split Route Atlas"). */
var HostRouteDialog = (new function($)
{
	'use strict';
	var initialized = false, visible = false;
	var currentBox = null, selectedIp = '';
	var traceCache = {};      // ip -> { state, tool, error, reached, hopCount, hops, ts }
	var activeTraces = {};    // ip -> { jobId, timer, backgroundOnly }
	var loginPending = false;

	function hostText(key, fallback) { return I18n.defaultValue('config_host_' + key, fallback); }

	function locStr(item)
	{
		var parts = [];
		if (item.City) parts.push(item.City);
		if (item.State) parts.push(item.State);
		if (item.Country) parts.push(item.Country);
		if (!parts.length && item.CountryName) parts.push(item.CountryName);
		return parts.join(', ');
	}

	function latencyTone(ms)
	{
		if (ms === null || ms === undefined) return 'is-bad';
		if (ms < 50) return 'is-good';
		if (ms < 150) return 'is-warn';
		return 'is-bad';
	}

	function stopTrace(ip)
	{
		var job = activeTraces[ip];
		if (!job) return;
		if (job.timer !== null) clearTimeout(job.timer);
		if (job.jobId)
		{
			RPC.call('hosttracecancel', [job.jobId], function() {}, function() {}, { timeout: 5000 });
		}
		delete activeTraces[ip];
	}

	function stopAllTraces()
	{
		Object.keys(activeTraces).forEach(stopTrace);
	}

	function applyHopCountToResult(box, ip, hopCount)
	{
		if (!box || !box.length || !hopCount) return;
		var result = box.data('result');
		if (!result || !Array.isArray(result.Addresses)) return;
		var changed = false;
		result.Addresses.forEach(function(a)
		{
			if (a.IP === ip && a.Hops !== hopCount)
			{
				a.Hops = hopCount;
				changed = true;
			}
		});
		if (changed && typeof Config !== 'undefined' && Config.refreshHostRouteSummary)
		{
			Config.refreshHostRouteSummary(box);
		}
	}

	function startTrace(ip, opts)
	{
		opts = opts || {};
		var force = !!opts.force;
		var targetBox = opts.box || currentBox;
		var cached = traceCache[ip];
		if (!force && cached && (Date.now() - cached.ts) < 120000)
		{
			if (cached.HopCount && targetBox) applyHopCountToResult(targetBox, ip, cached.HopCount);
			if (visible && selectedIp === ip) render();
			return;
		}
		if (!force && activeTraces[ip])
		{
			if (targetBox && !activeTraces[ip].box) activeTraces[ip].box = targetBox;
			return;
		}
		stopTrace(ip);
		var entry = { jobId: '', timer: null, backgroundOnly: !!opts.background, box: targetBox };
		activeTraces[ip] = entry;
		if (visible && selectedIp === ip) render();

		RPC.call('hosttracestart', [ip], function(res)
		{
			if (activeTraces[ip] !== entry) return;
			entry.jobId = res.JobID || '';
			handleTraceUpdate(ip, entry, res);
		}, function(msg, res)
		{
			if (activeTraces[ip] !== entry) return;
			delete activeTraces[ip];
			var errText = res && res.error ? res.error.message : String(msg);
			traceCache[ip] = {
				TargetIP: ip, State: 'failed', Tool: '', Error: errText,
				Reached: false, HopCount: 0, Hops: [], ts: Date.now()
			};
			if (visible && selectedIp === ip) render();
		}, { timeout: 10000 });
	}

	function handleTraceUpdate(ip, entry, res)
	{
		traceCache[ip] = $.extend({}, res, { ts: Date.now() });
		if (res.HopCount)
		{
			var targetBox = entry.box || currentBox || $('.config-host-lookup:visible').first();
			applyHopCountToResult(targetBox, ip, res.HopCount);
			if (currentBox && targetBox && currentBox[0] !== targetBox[0])
			{
				applyHopCountToResult(currentBox, ip, res.HopCount);
			}
		}
		if (visible && selectedIp === ip) render();
		if (res.State === 'running' && entry.jobId)
		{
			entry.timer = setTimeout(function()
			{
				if (activeTraces[ip] !== entry) return;
				RPC.call('hosttracestatus', [entry.jobId], function(next)
				{
					if (activeTraces[ip] !== entry) return;
					handleTraceUpdate(ip, entry, next);
				}, function()
				{
					if (activeTraces[ip] !== entry) return;
					delete activeTraces[ip];
					if (visible && selectedIp === ip) render();
				}, { timeout: 10000 });
			}, 350);
		}
		else
		{
			delete activeTraces[ip];
		}
	}

	function buildEndpoints(ctx)
	{
		var res = ctx.lookupResult || {};
		var addresses = res.Addresses || [];
		var family = ctx.ipVersion === 'ipv4' ? 4 : (ctx.ipVersion === 'ipv6' ? 6 : 0);
		var current = ctx.literal ? ctx.host : $.trim(ctx.address || '');
		var list = addresses.filter(function(a)
		{
			return !family || a.Family === family || a.IP === current;
		});
		if (current && !ctx.literal && !list.some(function(a) { return a.IP === current; }))
		{
			list = list.concat([{
				IP: current,
				Family: current.indexOf(':') !== -1 ? 6 : 4,
				City: '', State: '', StateName: '', Country: '', CountryName: '',
				ASN: 0, Org: '', PTR: '', Hops: null, LatencyMs: null,
				Active: true, Gone: true
			}]);
		}
		return list;
	}

	function effectiveActiveIp(ctx, list)
	{
		if (ctx.literal) return ctx.host;
		if (ctx.address) return ctx.address;
		var res = ctx.lookupResult || {};
		if (res.ActiveIP && list.some(function(a) { return a.IP === res.ActiveIP; })) return res.ActiveIP;
		if (res.FastestIP && list.some(function(a) { return a.IP === res.FastestIP; })) return res.FastestIP;
		return list.length ? list[0].IP : '';
	}

	function render()
	{
		if (!currentBox || typeof Config === 'undefined' || !Config.getHostInspectContext) return;
		var ctx = Config.getHostInspectContext(currentBox);
		if (!ctx) return;

		var list = buildEndpoints(ctx);
		var activeIp = effectiveActiveIp(ctx, list);
		var mode = ctx.address || ctx.literal ? 'pinned' : 'auto';
		var fastestIp = (ctx.lookupResult && ctx.lookupResult.FastestIP) || activeIp;
		if (!selectedIp || !list.some(function(a) { return a.IP === selectedIp; }))
		{
			selectedIp = activeIp || (list[0] && list[0].IP) || '';
		}
		var sel = list.find(function(a) { return a.IP === selectedIp; }) || list[0] || null;
		var logins = (ctx.logins || {});

		$('#HostRouteTitle').text('Route Atlas \u2014 ' + ctx.host + ':' + ctx.port);
		var meta = $('#HostRouteMeta').empty();
		$('<span class="host-route__pill"></span>').text(list.length + (list.length === 1 ? ' endpoint' : ' endpoints')).appendTo(meta);
		if (ctx.backbone)
		{
			$('<span class="host-route__pill"></span>').text(ctx.backbone).appendTo(meta);
		}
		if (ctx.literal && ctx.hostName)
		{
			$('<button type="button" class="btn btn-small host-route__use-name"></button>')
				.text(hostText('use_name', 'Use the name again') + ': ' + ctx.hostName)
				.on('click', function() { Config.pickHostInspectAddress(currentBox, '\u0001name'); })
				.appendTo(meta);
		}

		$('#HostRouteAutoBtn')
			.text(fastestIp ? 'Auto (' + fastestIp + ')' : 'Auto (fastest)')
			.toggleClass('btn-primary', mode === 'auto')
			.prop('disabled', ctx.literal || !list.length);

		$('#HostRoutePinBtn')
			.text(sel ? 'Pin ' + sel.IP : 'Pin Selected')
			.toggleClass('btn-primary', mode === 'pinned' && sel && sel.IP === activeIp)
			.prop('disabled', !sel);

		$('#HostRouteLoginBtn')
			.prop('disabled', loginPending || ctx.literal || !list.length)
			.text(loginPending ? hostText('checking', 'Checking logins\u2026') : hostText('check_login', 'Check Logins'));

		// Left rail: Endpoint comparison cards
		$('#HostRouteRailTitle').text('Resolved Endpoints (' + list.length + ')');
		var rail = $('#HostRouteRail').empty();
		if (!list.length)
		{
			$('<p class="host-route__empty"></p>').text(
				!ctx.lookupResult ? (hostText('looking', 'Looking up') + ' ' + (ctx.host || 'server') + '\u2026') :
				((ctx.lookupResult && ctx.lookupResult.Error) || 'No endpoints resolved for this host.')
			).appendTo(rail);
		}
		list.forEach(function(item)
		{
			var isSelected = sel && item.IP === sel.IP;
			var isActive = item.IP === activeIp;
			var tCache = traceCache[item.IP];
			var hopCount = item.Hops || (tCache && tCache.HopCount) || null;
			var lInfo = logins[item.IP];

			var btn = $('<button type="button" class="host-route__ep"></button>')
				.attr('data-select-ip', item.IP)
				.toggleClass('is-selected', !!isSelected)
				.toggleClass('is-active', !!isActive);

			var row1 = $('<div class="host-route__ep-row"></div>').appendTo(btn);
			var ipWrap = $('<span class="host-route__ep-ip mono"></span>');
			$('<span class="host-route__dot"></span>')
				.addClass(isActive ? 'is-live' : (item.LatencyMs === null || item.LatencyMs === undefined ? 'is-bad' : 'is-idle'))
				.appendTo(ipWrap);
			ipWrap.append(document.createTextNode(item.IP));
			row1.append(ipWrap);
			$('<span class="host-route__ep-ms mono"></span>')
				.addClass(latencyTone(item.LatencyMs))
				.text(item.LatencyMs !== null && item.LatencyMs !== undefined ? item.LatencyMs.toFixed(1) + ' ms' : 'fail')
				.appendTo(row1);

			var row2 = $('<div class="host-route__ep-sub"></div>').appendTo(btn);
			$('<span class="host-route__ep-loc"></span>')
				.text(item.Gone ? 'Not in current DNS' : (locStr(item) || 'IPv' + item.Family))
				.appendTo(row2);
			$('<span class="host-route__ep-hops mono"></span>')
				.text(hopCount ? hopCount + ' hops' : '\u2014')
				.appendTo(row2);

			var row3 = $('<div class="host-route__ep-sub"></div>').appendTo(btn);
			$('<span class="host-route__ep-asn mono"></span>')
				.text(item.ASN ? 'AS' + item.ASN + (item.Org ? ' \u00b7 ' + item.Org : '') : (item.Org || '\u2014'))
				.appendTo(row3);
			if (isActive)
			{
				$('<span class="host-route__badge"></span>')
					.text(mode === 'auto' ? 'Auto' : 'Pinned')
					.appendTo(row3);
			}
			else if (lInfo)
			{
				$('<span class="host-route__login-pill"></span>')
					.addClass(lInfo.state === 'ok' ? 'is-ok' : (lInfo.state === 'error' ? 'is-err' : 'is-busy'))
					.text(lInfo.state === 'ok' ? 'OK' : lInfo.text)
					.appendTo(row3);
			}
			rail.append(btn);
		});

		// Right detail pane
		var detailHead = $('#HostRouteDetailHead').empty();
		var traceBox = $('#HostRouteTrace').empty();
		if (!sel)
		{
			$('<p class="host-route__empty"></p>').text('Select an endpoint to inspect its route.').appendTo(traceBox);
			return;
		}

		var tRes = traceCache[sel.IP];
		var isRunning = !!(activeTraces[sel.IP] || (tRes && tRes.State === 'running'));
		var hops = (tRes && Array.isArray(tRes.Hops)) ? tRes.Hops : [];
		var hopCount = sel.Hops || (tRes && tRes.HopCount) || (hops.length ? hops[hops.length - 1].Hop : null);
		var lState = logins[sel.IP];

		var leftCol = $('<div class="host-route__detail-main"></div>').appendTo(detailHead);
		var ipHeading = $('<div class="host-route__detail-ip mono"></div>').text(sel.IP + ' ');
		if (sel.PTR)
		{
			$('<span class="host-route__detail-ptr"></span>').text('(' + sel.PTR + ')').appendTo(ipHeading);
		}
		leftCol.append(ipHeading);
		var metaParts = [];
		if (sel.ASN) metaParts.push('AS' + sel.ASN + (sel.Org ? ' ' + sel.Org : ''));
		else if (sel.Org) metaParts.push(sel.Org);
		var loc = locStr(sel);
		if (loc) metaParts.push(loc);
		metaParts.push('IPv' + sel.Family);
		metaParts.push('Login: ' + (lState ? lState.text : 'untested'));
		$('<div class="host-route__detail-sub"></div>').text(metaParts.join(' \u00b7 ')).appendTo(leftCol);

		var rightCol = $('<div class="host-route__detail-kpi"></div>').appendTo(detailHead);
		$('<div class="host-route__detail-ms mono"></div>')
			.addClass(latencyTone(sel.LatencyMs))
			.text(sel.LatencyMs !== null && sel.LatencyMs !== undefined ? sel.LatencyMs.toFixed(1) + ' ms' : 'Unreachable')
			.appendTo(rightCol);
		$('<div class="host-route__detail-hops"></div>')
			.text(hopCount ? hopCount + ' hops' : (isRunning ? 'Tracing\u2026' : 'No route'))
			.appendTo(rightCol);

		// Trace toolbar
		var panel = $('<div class="host-route__trace-card"></div>').appendTo(traceBox);
		var bar = $('<div class="host-route__trace-bar"></div>').appendTo(panel);
		var barTitle = $('<div class="host-route__trace-title"></div>').appendTo(bar);
		$('<span class="host-route__dot"></span>')
			.addClass(isRunning ? 'is-warn is-pulse' : (tRes && tRes.State === 'failed' ? 'is-bad' : 'is-live'))
			.appendTo(barTitle);
		barTitle.append(document.createTextNode('Active Traceroute \u2192 '));
		$('<span class="mono"></span>').text(sel.IP).appendTo(barTitle);
		var subLabel = isRunning
			? ' (' + hops.length + ' hops probing\u2026)'
			: (hops.length ? ' (' + hops.length + ' hops' + (tRes && tRes.Tool ? ' \u00b7 ' + tRes.Tool : '') + ')' : '');
		if (subLabel)
		{
			$('<span class="host-route__trace-count"></span>').text(subLabel).appendTo(barTitle);
		}
		$('<button type="button" class="btn btn-small host-route__retrace"></button>')
			.text('Re-trace')
			.on('click', function() { startTrace(sel.IP, { force: true }); })
			.appendTo(bar);

		if (tRes && tRes.State === 'failed' && !hops.length)
		{
			$('<p class="host-route__trace-err"></p>').text(tRes.Error || 'Traceroute failed.').appendTo(panel);
		}
		else if (!hops.length)
		{
			$('<p class="host-route__trace-wait"></p>').text(
				isRunning ? 'Discovering hops and enriching PTR, ASN & GeoIP\u2026' : 'Click Re-trace to run an active traceroute.'
			).appendTo(panel);
		}
		else
		{
			var maxMs = hops.reduce(function(m, h) { return h.LatencyMs && h.LatencyMs > m ? h.LatencyMs : m; }, 25);
			var wrap = $('<div class="host-route__table-wrap"></div>').appendTo(panel);
			var table = $('<table class="table host-route__table"><thead><tr>' +
				'<th>Hop</th><th>IP &amp; Reverse DNS</th><th>ASN / Network</th><th>GeoIP Location</th><th>Latency</th>' +
				'</tr></thead><tbody></tbody></table>').appendTo(wrap);
			var tbody = table.find('tbody');
			var prevAsn = 0;
			hops.forEach(function(h)
			{
				var asnChanged = h.ASN > 0 && prevAsn > 0 && h.ASN !== prevAsn;
				if (h.ASN > 0) prevAsn = h.ASN;
				var tr = $('<tr></tr>').appendTo(tbody);
				$('<td class="mono host-route__td-hop"></td>').text(String(h.Hop).padStart(2, '0')).appendTo(tr);

				var ipTd = $('<td class="mono"></td>').appendTo(tr);
				$('<div></div>').text(h.IP || '*').appendTo(ipTd);
				if (h.PTR) $('<div class="host-route__sub mono"></div>').text(h.PTR).appendTo(ipTd);

				var asnTd = $('<td></td>').appendTo(tr);
				if (h.ASN)
				{
					var top = $('<div class="host-route__asn-row"></div>').appendTo(asnTd);
					$('<span class="mono"></span>').text('AS' + h.ASN).appendTo(top);
					if (asnChanged) $('<span class="host-route__handoff"></span>').text('handoff').appendTo(top);
					if (h.Org) $('<div class="host-route__sub"></div>').text(h.Org).appendTo(asnTd);
				}
				else
				{
					$('<span class="host-route__sub"></span>').text(h.Org || '\u2014').appendTo(asnTd);
				}

				$('<td></td>').text(locStr(h) || '\u2014').appendTo(tr);

				var latTd = $('<td class="host-route__td-lat"></td>').appendTo(tr);
				$('<div class="mono host-route__lat-val"></div>')
					.addClass(latencyTone(h.LatencyMs))
					.text(h.LatencyMs !== null && h.LatencyMs !== undefined ? h.LatencyMs.toFixed(1) + ' ms' : 'timeout')
					.appendTo(latTd);
				var pct = h.LatencyMs === null || h.LatencyMs === undefined ? 100 : Math.max(4, Math.min(100, (h.LatencyMs / maxMs) * 100));
				var barWrap = $('<div class="host-route__bar"></div>').appendTo(latTd);
				$('<div class="host-route__bar-fill"></div>')
					.addClass(latencyTone(h.LatencyMs))
					.css('width', pct + '%')
					.appendTo(barWrap);
			});
		}

		var foot = $('#HostRouteFoot').empty();
		if (ctx.lookupResult && ctx.lookupResult.GeoIP)
		{
			$('<a href="https://db-ip.com" target="_blank" rel="noopener"></a>').text(hostText('source', 'IP location data by DB-IP')).appendTo(foot);
		}
		else
		{
			$('<span></span>').text(hostText('no_geoip', 'City, country and ASN need the DB-IP Lite files, which this install does not have.')).appendTo(foot);
		}
	}

	this.init = function()
	{
		if (initialized) return;
		initialized = true;
		$('#HostRouteDialog').on('hidden', function()
		{
			visible = false;
			stopAllTraces();
		});
		$('#HostRouteRail').on('click', '.host-route__ep', function()
		{
			var ip = $(this).attr('data-select-ip');
			if (!ip) return;
			selectedIp = ip;
			render();
			startTrace(ip, { force: false });
		});
		$('#HostRouteAutoBtn').on('click', function()
		{
			if (!currentBox || typeof Config === 'undefined') return;
			Config.pickHostInspectAddress(currentBox, '');
			var ctx = Config.getHostInspectContext(currentBox);
			if (ctx && ctx.lookupResult && ctx.lookupResult.ActiveIP)
			{
				selectedIp = ctx.lookupResult.ActiveIP;
			}
			render();
			if (selectedIp && selectedIp.indexOf('%') === -1)
			{
				startTrace(selectedIp, { force: false, box: currentBox });
			}
		});
		$('#HostRoutePinBtn').on('click', function()
		{
			if (!currentBox || !selectedIp || typeof Config === 'undefined') return;
			Config.pickHostInspectAddress(currentBox, selectedIp);
			render();
		});
		$('#HostRouteLoginBtn').on('click', function()
		{
			if (!currentBox || loginPending || typeof Config === 'undefined') return;
			loginPending = true;
			render();
			Config.checkHostInspectLogins(currentBox, function()
			{
				if (visible) render();
			}, function()
			{
				loginPending = false;
				if (visible) render();
			});
		});
	};

	this.ensureBackgroundTrace = function(box, ip)
	{
		if (!ip || ip.indexOf('%') !== -1) return;
		startTrace(ip, { force: false, background: true, box: box });
	};

	this.syncFromBox = function(box)
	{
		if (visible && currentBox && box && box[0] === currentBox[0])
		{
			render();
			if (selectedIp && selectedIp.indexOf('%') === -1 && !activeTraces[selectedIp])
			{
				var cached = traceCache[selectedIp];
				if (!cached || (Date.now() - cached.ts) >= 120000)
				{
					startTrace(selectedIp, { force: false });
				}
			}
		}
	};

	this.showModal = function(box, initialIp)
	{
		this.init();
		currentBox = box;
		visible = true;
		var ctx = typeof Config !== 'undefined' && Config.getHostInspectContext ? Config.getHostInspectContext(box) : null;
		var list = ctx ? buildEndpoints(ctx) : [];
		selectedIp = initialIp || (ctx ? effectiveActiveIp(ctx, list) : '');
		render();
		$('#HostRouteDialog').modal({ backdrop: 'static' });
		if (selectedIp && selectedIp.indexOf('%') === -1)
		{
			startTrace(selectedIp, { force: false });
		}
	};
}(jQuery));
