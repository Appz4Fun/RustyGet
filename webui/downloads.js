/*
 * This file is part of RustyGet.
 *
 * Copyright (C) 2012-2019 Andrey Prygunkov <hugbug@users.sourceforge.net>
 * Copyright (C) 2024-2026 Denis <denis@nzbget.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * In this module:
 *   1) Download tab;
 *   2) Functions for html generation for downloads, also used from other modules (edit and add dialogs);
 *   3) Popup menus in downloads list.
 */

/*** DOWNLOADS TAB ***********************************************************/

var Downloads = (new function($)
{
	'use strict';

	// Controls
	var $DownloadsTable;
	var $DownloadsTabBadge;
	var $DownloadsTabBadgeEmpty;
	var $DownloadQueueEmpty;
	var $DownloadsRecordsPerPage;
	var $DownloadsTable_Name;
	var $PriorityMenu;
	var $CategoryMenu;

	// State
	var notification = null;
	var updateTabInfo;
	var groups = [];
	var nameColumnWidth = null;
	var cached = false;
	var lastDownloadRate;
	var drawnHistory;
	var listGroupsSubs = [];

	var statusData = {
		'QUEUED': { Text: 'status_queued_cap', PostProcess: false },
		'FETCHING': { Text: 'status_fetching_cap', PostProcess: false },
		'DOWNLOADING': { Text: 'status_downloading_cap', PostProcess: false },
		'QS_QUEUED': { Text: 'status_qs_queued_cap', PostProcess: true },
		'QS_EXECUTING': { Text: 'status_queue_script_cap', PostProcess: true },
		'PP_QUEUED': { Text: 'status_pp_queued_cap', PostProcess: true },
		'PAUSED': { Text: 'status_paused_cap', PostProcess: false },
		'LOADING_PARS': { Text: 'status_checking_cap', PostProcess: true },
		'VERIFYING_SOURCES': { Text: 'status_checking_cap', PostProcess: true },
		'REPAIRING': { Text: 'status_repairing_cap', PostProcess: true },
		'STREAM_REPAIRING': { Text: 'status_stream_repairing_cap', PostProcess: true },
		'VERIFYING_REPAIRED': { Text: 'status_verifying_cap', PostProcess: true },
		'RENAMING': { Text: 'status_renaming_cap', PostProcess: true },
		'MOVING': { Text: 'status_moving_cap', PostProcess: true },
		'POST_DOWNLOAD_RENAMING': { Text: 'status_post_download_renaming_cap', PostProcess: true },
		'POST_UNPACK_RENAMING': { Text: 'status_post_unpack_renaming_cap', PostProcess: true },
		'UNPACKING': { Text: 'status_unpacking_cap', PostProcess: true },
		'EXECUTING_SCRIPT': { Text: 'status_processing_cap', PostProcess: true },
		'PP_FINISHED': { Text: 'status_finished_cap', PostProcess: false }
		};
	this.statusData = statusData;
	this.groups = [];

	this.init = function(options)
	{
		updateTabInfo = options.updateTabInfo;

		$DownloadsTable = $('#DownloadsTable');
		$DownloadsTabBadge = $('#DownloadsTabBadge');
		$DownloadsTabBadgeEmpty = $('#DownloadsTabBadgeEmpty');
		$DownloadQueueEmpty = $('#DownloadQueueEmpty');
		$DownloadsRecordsPerPage = $('#DownloadsRecordsPerPage');
		$DownloadsTable_Name = $('#DownloadsTable_Name');
		$PriorityMenu = $('#PriorityMenu');
		$CategoryMenu = $('#DownloadsCategoryMenu');

		var recordsPerPage = UISettings.read('DownloadsRecordsPerPage', 10);
		$DownloadsRecordsPerPage.val(recordsPerPage);
		$('#DownloadsTable_filter').val('');

		$DownloadsTable.fasttable(
			{
				filterInput: '#DownloadsTable_filter',
				filterClearButton: '#DownloadsTable_clearfilter',
				pagerContainer: '#DownloadsTable_pager',
				infoContainer: '#DownloadsTable_info',
				infoEmpty: '&nbsp;', // this is to disable default message "No records"
				pageSize: recordsPerPage,
				maxPages: UISettings.miniTheme ? 1 : 5,
				pageDots: !UISettings.miniTheme,
				rowSelect: UISettings.rowSelect,
				shortcuts: true,
				fillFieldsCallback: fillFieldsCallback,
				renderCellCallback: renderCellCallback,
				updateInfoCallback: updateInfo,
				dragStartCallback: Refresher.pause,
				dragEndCallback: dragEndCallback,
				dragBlink: 'update'
			});

		$DownloadsTable.on('click', 'a', itemClick);
		$DownloadsTable.on('click', 'td:nth-child(2).dropdown-cell > div:not(.dropdown-disabled)', priorityClick);
		$DownloadsTable.on('click', 'td:nth-child(3).dropdown-cell > div', statusClick);
		$DownloadsTable.on('click', 'td:nth-child(5).dropdown-cell > div:not(.dropdown-disabled)', categoryClick);
		$PriorityMenu.on('click', 'a', priorityMenuClick);
		$CategoryMenu.on('click', 'a', categoryMenuClick);

		DownloadsActionsMenu.init();

		Options.subscribe(DownloadsUI);
		I18n.subscribe(function onLangChange() { Downloads.redraw(true); });
	}
	

	this.applyTheme = function()
	{
		this.redraw(true);
		$DownloadsTable.fasttable('setPageSize', UISettings.read('DownloadsRecordsPerPage', 10),
			UISettings.miniTheme ? 1 : 5, !UISettings.miniTheme);
	}

	this.update = function()
	{
		RPC.call('listgroups', [], groups_loaded, null, { prefer_cached: true });
	}

	this.subscribe = function(sub)
	{
		listGroupsSubs.push(sub);
	}

	function notifyAll(data)
	{
		listGroupsSubs.forEach(function(sub)
		{
			sub.update(data);
		});
	}

	function groups_loaded(_groups, _cached)
	{
		$('#DownloadsTable_Category').css('width', DownloadsUI.calcCategoryColumnWidth());

		cached = _cached;
		if (!Refresher.isPaused() && !cached)
		{
			groups = _groups;
			Downloads.groups = groups;
			prepare();
		}
		notifyAll(groups);
		RPC.next();
	}

	function prepare()
	{
		for (var j=0, jl=groups.length; j < jl; j++)
		{
			var group = groups[j];
			group.postprocess = statusData[group.Status].PostProcess;
		}
	}

	this.redraw = function(force)
	{
		if (!Status.status)
		{
			return;
		}

		// the copies listed under a row come from History: a new History
		// reply redraws even when the queue is unchanged
		if (cached && !force && lastDownloadRate === Status.status.DownloadRate && drawnHistory === History.items)
		{
			return;
		}

		if (!Refresher.isPaused())
		{
			redraw_table();
			lastDownloadRate = Status.status.DownloadRate;
		}

		Util.show($DownloadsTabBadge, groups.length > 0);
		Util.show($DownloadsTabBadgeEmpty, groups.length === 0 && UISettings.miniTheme);
		Util.show($DownloadQueueEmpty, groups.length === 0);
	}

	this.resize = function()
	{
		calcProgressLabels();
	}

	/*** TABLE *************************************************************************/

	var SEARCH_FIELDS = ['name', 'status', 'priority', 'category', 'estimated', 'age', 'size', 'remaining'];

	// F16: a fleet of copies grouped by name is ONE row in Downloads, its
	// primary's, with the other copies listed under it when opened. The order
	// is the daemon's failover order (DupeFleetOrder), never re-ranked here.
	// A download with copies under its DupeKey that are no fleet (backups in
	// History, other queued copies) gets the same toggle and list; its own row
	// stays, and so do the rows of its queued siblings.
	function redraw_table()
	{
		var data = [];
		drawnHistory = History.items;
		var fleets = DownloadsUI.buildFleets(groups, History.items);

		for (var i=0; i < groups.length; i++)
		{
			var group = groups[i];
			var fleet = fleets.byId[group.NZBID];
			group.fleet = null;
			if (fleet && fleet.members.length > 1)
			{
				if (fleet.leader !== group)
				{
					continue;
				}
				group.fleet = fleet;
			}
			else if (fleets.copiesById[group.NZBID])
			{
				group.fleet = fleets.copiesById[group.NZBID];
			}

			var shownName = Util.displayNZBName(group);
			group.name = shownName + (shownName !== group.NZBName ? ' ' + group.NZBName : '') + ' ' + ReleaseName.forGroup(group).headline;
			group.status = DownloadsUI.buildStatusText(group);
			group.priority = DownloadsUI.buildPriorityText(group.MaxPriority);
			group.category = group.Category;
			group.estimated = DownloadsUI.buildEstimated(group);
			group.size = Util.formatSizeMB(group.FileSizeMB, group.FileSizeLo);
			group.sizemb = group.FileSizeMB;
			group.sizegb = group.FileSizeMB / 1024;
			group.left = DownloadsUI.formatRemaining(group);
			group.leftmb = Math.max(0, group.RemainingSizeMB-group.PausedSizeMB);
			group.leftgb = group.leftmb / 1024;
			group.dupe = DownloadsUI.buildDupeText(group.DupeKey, group.DupeScore, group.DupeMode);
			var age_sec = new Date().getTime() / 1000 - (group.MinPostTime + UISettings.timeZoneCorrection*60*60);
			group.age = Util.formatAge(group.MinPostTime + UISettings.timeZoneCorrection*60*60);
			group.agem = Util.round0(age_sec / 60);
			group.ageh = Util.round0(age_sec / (60*60));
			group.aged = Util.round0(age_sec / (60*60*24));

			group._search = SEARCH_FIELDS;

			var item =
			{
				id: group.NZBID,
				data: group
			};

			data.push(item);
		}

		$DownloadsTable.fasttable('update', data);
	}

	function fillFieldsCallback(item)
	{
		var group = item.data;

		var status = DownloadsUI.buildStatus(group);
		var priority = DownloadsUI.buildPriority(group);
		var progresslabel = DownloadsUI.buildProgressLabel(group, nameColumnWidth);
		var progress = DownloadsUI.buildProgress(group, item.data.size, item.data.left, item.data.estimated);
		var dupe = DownloadsUI.buildDupe(group.DupeKey, group.DupeScore, group.DupeMode);

		// there is no propagation delay any more: files are fetched as soon as they are queued
		var propagation = '';

		var name = ReleaseName.nameHtml(group, '<a href="#" data-nzbid="' + group.NZBID + '">');
		name += DownloadsUI.buildEncryptedLabel(group);

		var url = '';
		if (group.Kind === 'URL')
		{
			url = '<span class="label label-info">' + I18n.translate('label_kind_url') + '</span> ';
		}

		var health = '';
		var shownHealth = DownloadsUI.shownHealth(group);
		if (shownHealth < 1000 && (!group.postprocess ||
			(group.Status === 'PP_QUEUED' && group.PostTotalTimeSec === 0)))
		{
			health = ' <span class="label ' +
				(shownHealth >= group.CriticalHealth ? 'label-warning' : 'label-important') +
				'">' + DownloadsUI.healthText(group) + '</span> ';
		}

		var category = group.Category !== '' ? Util.textToHtml(group.Category) : '<span class="none-category">' + I18n.translate('label_none') + '</span>';
		var backup = DownloadsUI.buildBackupLabel(group);
		var dupeScore = DownloadsUI.buildDupeScoreLabel(group.DupeScore, DownloadsUI.shownHealth(group), group.Parameters, true);

		if (!UISettings.miniTheme)
		{
			priority = '<div data-nzbid="' + group.NZBID + '"' +  (group.postprocess ? ' class="dropdown-disabled"' : '') + '>' + priority + '</div>';
			status = '<div data-nzbid="' + group.NZBID + '">' + status + '</div>';
			category = '<div data-nzbid="' + group.NZBID + '"' +  (group.postprocess ? ' class="dropdown-disabled"' : '') + '>' + category + '</div>';
			var info = name + ' ' + url + dupe + dupeScore + DownloadsUI.buildTwinGroupLabel(group.Parameters, group.Status !== 'PAUSED') + health + backup + propagation + progresslabel +
				DownloadsUI.buildFleetRow(group.fleet);
			item.fields = ['<div class="check img-check"></div>', priority, status, info, category, item.data.age, progress, item.data.estimated];
		}
		else
		{
			var info = '<div class="check img-check"></div><span class="row-title">' +
				name + '</span>' + url + ' ' + (group.MaxPriority == 0 ? '' : priority) +
				' ' + (group.Status === 'QUEUED' ? '' : status) + dupe + dupeScore + DownloadsUI.buildTwinGroupLabel(group.Parameters, group.Status !== 'PAUSED') + health + backup + propagation;
			if (group.Category !== '')
			{
				info += ' <span class="label label-status">' + category + '</span>';
			}

			info += DownloadsUI.buildFleetRow(group.fleet);
			if (progresslabel)
			{
				progress = '<div class="downloads-progresslabel">' + progresslabel + '</div>' + progress;
			}
			item.fields = [info, progress];
		}
	}

	function renderCellCallback(cell, index, item)
	{
		if (index === 1)
		{
			cell.className = 'priority-cell' + (!UISettings.miniTheme ? ' dropdown-cell' : '');
		}
		else if (index === 2 || index === 4)
		{
			cell.className = !UISettings.miniTheme ? 'dropdown-cell dropafter-cell' : '';
		}
		else if (6 <= index && index <= 8)
		{
			cell.className = 'text-right';
		}
	}

	this.recordsPerPageChange = function()
	{
		var val = $DownloadsRecordsPerPage.val();
		UISettings.write('DownloadsRecordsPerPage', val);
		$DownloadsTable.fasttable('setPageSize', val);
	}

	function updateInfo(stat)
	{
		updateTabInfo($DownloadsTabBadge, stat);
	}

	function calcProgressLabels()
	{
		var progressLabels = $('.label-inline', $DownloadsTable);

		if (UISettings.miniTheme)
		{
			nameColumnWidth = null;
			progressLabels.css('max-width', '');
			return;
		}

		progressLabels.hide();
		nameColumnWidth = Math.max($DownloadsTable_Name.width(), 50) - 4*2;  // 4 - padding of span
		progressLabels.css('max-width', nameColumnWidth);
		progressLabels.show();
	}

	this.processShortcut = function(key)
	{
		switch (key)
		{
			case 'A': Upload.addClick(); return true;
			case 'D': case 'Delete': case 'Meta+Backspace': Downloads.deleteClick(); return true;
			case 'E': case 'Enter': Downloads.editClick(); return true;
			case 'U': Downloads.moveClick('up'); return true;
			case 'N': Downloads.moveClick('down'); return true;
			case 'T': Downloads.moveClick('top'); return true;
			case 'B': Downloads.moveClick('bottom'); return true;
			case 'P': Downloads.pauseClick(); return true;
			case 'R': Downloads.resumeClick(); return true;
			case 'M': Downloads.mergeClick(); return true;
		}
		return $DownloadsTable.fasttable('processShortcut', key);
	}

	/*** EDIT ******************************************************/

	function findGroup(nzbid)
	{
		for (var i=0; i<groups.length; i++)
		{
			var gr = groups[i];
			if (gr.NZBID == nzbid)
			{
				return gr;
			}
		}
		return null;
	}

	function itemClick(e)
	{
		e.preventDefault();
		e.stopPropagation();
		if ($(this).hasClass('fleet-toggle'))
		{
			$(this).blur();
			DownloadsUI.toggleFleet($(this).attr('data-fleet-key'));
			Downloads.redraw(true);
			return;
		}
		var nzbid = $(this).attr('data-nzbid');
		var area = $(this).attr('data-area');
		$(this).blur();
		if ($(this).attr('data-fleet-source') === 'history')
		{
			// a copy in History listed under the row: its History panel
			DetailsPanel.open('history', nzbid);
			return;
		}
		DownloadsEditDialog.showModal(nzbid, groups, area);
	}

	function editCompleted()
	{
		Refresher.update();
		if (notification)
		{
			PopupNotification.show(notification);
			notification = null;
		}
	}

	/*** CHECKMARKS ******************************************************/

	function checkBuildEditIDList(allowPostProcess, allowUrl, allowEmpty)
	{
		var checkedRows = $DownloadsTable.fasttable('checkedRows');

		var checkedEditIDs = [];
		for (var i = 0; i < groups.length; i++)
		{
			var group = groups[i];
			if (checkedRows[group.NZBID])
			{
				if (group.postprocess && !allowPostProcess)
				{
					PopupNotification.show('#Notif_Downloads_CheckPostProcess');
					return null;
				}
				if (group.Kind === 'URL' && !allowUrl)
				{
					PopupNotification.show('#Notif_Downloads_CheckURL');
					return null;
				}

				checkedEditIDs.push(group.NZBID);
			}
		}

		if (checkedEditIDs.length === 0 && !allowEmpty)
		{
			PopupNotification.show('#Notif_Downloads_Select');
			return null;
		}

		return checkedEditIDs;
	}

	function buildContextIdList(group)
	{
		var editIds = checkBuildEditIDList(true, true, true);
		if (editIds.indexOf(group.NZBID) === -1)
		{
			editIds = [group.NZBID];
		}
		return editIds;
	}
	this.buildContextIdList = buildContextIdList;

	/*** TOOLBAR: SELECTED ITEMS ******************************************************/

	this.editClick = function()
	{
		var checkedEditIDs = checkBuildEditIDList(false, true);
		if (!checkedEditIDs)
		{
			return;
		}

		if (checkedEditIDs.length == 1)
		{
			DownloadsEditDialog.showModal(checkedEditIDs[0], groups);
		}
		else
		{
			DownloadsMultiDialog.showModal(checkedEditIDs, groups);
		}
	}

	this.mergeClick = function()
	{
		var checkedEditIDs = checkBuildEditIDList(false, false);
		if (!checkedEditIDs)
		{
			return;
		}

		if (checkedEditIDs.length < 2)
		{
			PopupNotification.show('#Notif_Downloads_SelectMulti');
			return;
		}

		DownloadsMergeDialog.showModal(checkedEditIDs, groups);
	}

	this.pauseClick = function()
	{
		var checkedEditIDs = checkBuildEditIDList(false, false);
		if (!checkedEditIDs)
		{
			return;
		}
		notification = '#Notif_Downloads_Paused';
		RPC.call('editqueue', ['GroupPause', '', checkedEditIDs], editCompleted);
	}

	this.resumeClick = function()
	{
		var checkedEditIDs = checkBuildEditIDList(false, false);
		if (!checkedEditIDs)
		{
			return;
		}
		notification = '#Notif_Downloads_Resumed';
		RPC.call('editqueue', ['GroupResume', '', checkedEditIDs], function()
		{
			if (Options.option('ParCheck') === 'force')
			{
				editCompleted();
			}
			else
			{
				RPC.call('editqueue', ['GroupPauseExtraPars', '', checkedEditIDs], editCompleted);
			}
		});
	}

	this.deleteClick = function()
	{
		var checkedRows = $DownloadsTable.fasttable('checkedRows');
		var downloadIDs = [];
		var postprocessIDs = [];
		var hasNzb = false;
		var hasUrl = false;
		for (var i = 0; i < groups.length; i++)
		{
			var group = groups[i];
			if (checkedRows[group.NZBID])
			{
				if (group.postprocess)
				{
					postprocessIDs.push(group.NZBID);
				}
				downloadIDs.push(group.NZBID);
				hasNzb = hasNzb || group.Kind === 'NZB';
				hasUrl = hasUrl || group.Kind === 'URL';
			}
		}

		if (downloadIDs.length === 0 && postprocessIDs.length === 0)
		{
			PopupNotification.show('#Notif_Downloads_Select');
			return;
		}

		notification = '#Notif_Downloads_Deleted';

		var deletePosts = function()
		{
			if (postprocessIDs.length > 0)
			{
				RPC.call('editqueue', ['PostDelete', '', postprocessIDs], editCompleted);
			}
			else
			{
				editCompleted();
			}
		};

		var deleteGroups = function(command)
		{
			if (downloadIDs.length > 0)
			{
				RPC.call('editqueue', [command, '', downloadIDs], deletePosts);
			}
			else
			{
				deletePosts();
			}
		};

		DownloadsUI.deleteConfirm(deleteGroups, true, hasNzb, hasUrl, downloadIDs.length);
	}

	this.moveClick = function(action)
	{
		var checkedEditIDs = checkBuildEditIDList(true, true);
		if (!checkedEditIDs)
		{
			return;
		}

		var EditAction = '';
		var EditOffset = 0;
		switch (action)
		{
			case 'top':
				EditAction = 'GroupMoveTop';
				checkedEditIDs.reverse();
				break;
			case 'bottom':
				EditAction = 'GroupMoveBottom';
				break;
			case 'up':
				EditAction = 'GroupMoveOffset';
				EditOffset = -1;
				break;
			case 'down':
				EditAction = 'GroupMoveOffset';
				EditOffset = 1;
				checkedEditIDs.reverse();
				break;
		}

		notification = '';
		RPC.call('editqueue', [EditAction, '' + EditOffset, checkedEditIDs], editCompleted);
	}

	this.sort = function(order, e)
	{
		e.preventDefault();
		e.stopPropagation();
		var checkedEditIDs = checkBuildEditIDList(true, true, true);
		notification = '#Notif_Downloads_Sorted';
		RPC.call('editqueue', ['GroupSort', order, checkedEditIDs], editCompleted);
	}

	function dragEndCallback(info)
	{
		if (info)
		{
			RPC.call('editqueue', [info.direction === 'after' ? 'GroupMoveAfter' : 'GroupMoveBefore',
				'' + info.position, info.ids], function(){ Refresher.resume(true); });
		}
		else
		{
			Refresher.resume();
		}
	}

	function priorityClick(e)
	{
		e.preventDefault();
		e.stopPropagation();
		var group = findGroup($(this).attr('data-nzbid'));
		var editIds = buildContextIdList(group);
		$PriorityMenu.data('nzbids', editIds);
		DownloadsUI.updateContextWarning($PriorityMenu, editIds);
		$('i', $PriorityMenu).css('visibility','hidden');
		$('li[data=' + group.MaxPriority + '] i', $PriorityMenu).css('visibility','visible');
		Frontend.showPopupMenu($PriorityMenu, 'left',
			{ left: $(this).offset().left - 30, top: $(this).offset().top,
				width: $(this).width() + 30, height: $(this).outerHeight() - 2});
	}

	function priorityMenuClick(e)
	{
		e.preventDefault();
		var priority = $(this).parent().attr('data');
		var nzbids = $PriorityMenu.data('nzbids');
		notification = '#Notif_Downloads_Changed';
		RPC.call('editqueue', ['GroupSetPriority', '' + priority, nzbids], editCompleted);
	}

	function statusClick(e)
	{
		e.preventDefault();
		e.stopPropagation();
		var group = findGroup($(this).attr('data-nzbid'));

		DownloadsActionsMenu.showPopupMenu(group, 'left',
			{ left: $(this).offset().left - 30, top: $(this).offset().top,
				width: $(this).width() + 30, height: $(this).outerHeight() - 2 },
			function(_notification) { notification = _notification; },
			editCompleted);
	}

	function categoryClick(e)
	{
		e.preventDefault();
		e.stopPropagation();
		DownloadsUI.fillCategoryMenu($CategoryMenu);
		var group = findGroup($(this).attr('data-nzbid'));

		if (group.postprocess)
		{
			return;
		}

		var editIds = buildContextIdList(group);
		$CategoryMenu.data('nzbids', editIds);
		DownloadsUI.updateContextWarning($CategoryMenu, editIds);
		$('i', $CategoryMenu).text('');
		$('li[data="' + group.Category + '"] i', $CategoryMenu).text('done');

		Frontend.showPopupMenu($CategoryMenu, 'left',
			{ left: $(this).offset().left - 30, top: $(this).offset().top,
				width: $(this).width() + 30, height: $(this).outerHeight() - 2 });
	}

	function categoryMenuClick(e)
	{
		e.preventDefault();
		var category = $(this).parent().attr('data');
		var nzbids = $CategoryMenu.data('nzbids');
		notification = '#Notif_Downloads_Changed';
		RPC.call('editqueue', ['GroupApplyCategory', category, nzbids], editCompleted);
	}

}(jQuery));


/*** FUNCTIONS FOR HTML GENERATION (also used from other modules) *****************************/

var DownloadsUI = (new function($)
{
	'use strict';

	// State
	var categoryColumnWidth = null;
	var dupeCheck = null;
	var minLevel = null;

	// a server's level: Priority 1-5 is level 0-4; an older configuration has Level
	function serverLevel(id)
	{
		var priority = parseInt(Options.option('Server' + id + '.Priority'));
		return isNaN(priority) ? (parseInt(Options.option('Server' + id + '.Level')) || 0) : Math.max(1, Math.min(5, priority)) - 1;
	}

	this.fillPriorityCombo = function(combo)
	{
		combo.empty();
		combo.append($('<option value="900"></option>').text(I18n.translate('priority_force').toLowerCase()));
		combo.append($('<option value="100"></option>').text(I18n.translate('priority_very_high').toLowerCase()));
		combo.append($('<option value="50"></option>').text(I18n.translate('priority_high').toLowerCase()));
		combo.append($('<option value="0"></option>').text(I18n.translate('priority_normal').toLowerCase()));
		combo.append($('<option value="-50"></option>').text(I18n.translate('priority_low').toLowerCase()));
		combo.append($('<option value="-100"></option>').text(I18n.translate('priority_very_low').toLowerCase()));
	}

	this.fillCategoryCombo = function(combo)
	{
		combo.empty();
		combo.append($('<option value=""></option>').text(I18n.translate('label_none')));

		for (var i=0; i < Options.categories.length; i++)
		{
			combo.append($('<option></option>').text(Options.categories[i]));
		}
	}

	this.fillCategoryMenu = function(menu)
	{
		if (menu.data('initialized'))
		{
			return;
		}
		var templ = $('li:last-child', menu);
		for (var i=0; i < Options.categories.length; i++)
		{
			var item = templ.clone().show();
			$('td:last-child', item).text(Options.categories[i]);
			item.attr('data', Options.categories[i]);
			menu.append(item);
		}
		menu.data('initialized', true);
	}

	this.buildStatusText = function(group)
	{
		var statusTextKey = Downloads.statusData[group.Status].Text;
		if (statusTextKey === undefined)
		{
			return I18n.translate('label_error') + ' (' + group.Status + ')';
		}
		return I18n.translate(statusTextKey);
	}

	this.buildStatus = function(group)
	{
		var statusTextKey = Downloads.statusData[group.Status].Text;
		var statusText = I18n.translate(statusTextKey);
		var badgeClass = '';

		if (group.postprocess && group.Status !== 'PP_QUEUED' && group.Status !== 'QS_QUEUED')
		{
			badgeClass = Status.status.PostPaused && group.MinPriority < 900 ? 'label-warning' : 'label-success';
		}
		else if (group.Status === 'DOWNLOADING' || group.Status === 'FETCHING' || group.Status === 'QS_EXECUTING')
		{
			badgeClass = 'label-success';
		}
		else if (group.Status === 'PAUSED')
		{
			badgeClass = 'label-warning';
		}
		else if (statusText === undefined)
		{
			statusText = I18n.translate('label_error') + ' (' + group.Status + ')';
			badgeClass = 'label-important';
		}

		var badge = '<span class="label label-status ' + badgeClass + ' text-uppercase">' + statusText + '</span>';

		// a live stream-repair pass (option DupeArticleFallback=live) runs while
		// the collection is still downloading and has no post-processing badge of
		// its own - flag it so the repair activity is visible
		if (group.LiveRepairing)
		{
			badge += ' <span class="label label-status label-info text-uppercase" title="' +
				I18n.translate('label_live_repair_hint') + '">' +
				I18n.translate('label_live_repair') + '</span>';
		}

		var paced = DownloadsUI.unpackPacedText(group);
		if (paced)
		{
			badge += ' <span class="label label-status label-info dl-unpack-paced" title="' +
				Util.textToAttr(DownloadsUI.unpackPacedHint(group)) + '">' + Util.textToHtml(paced) + '</span>';
		}

		return badge;
	}

	// "paced to unpack (X MB/s)" while the daemon holds this download to its direct
	// unpack's speed (option UnpackPacing), or '' when it does not.
	this.unpackPacedText = function(group)
	{
		if (!group || !group.UnpackPaced)
		{
			return '';
		}
		var rate = Number(group.UnpackPaceRate) || 0;
		return I18n.translate('label_unpack_paced', Util.formatSpeed(rate));
	}

	this.unpackPacedHint = function(group)
	{
		return I18n.translate(group && group.UnpackPaceYield ? 'label_unpack_paced_yield_hint' : 'label_unpack_paced_hint');
	}

	// Combine 32-bit Hi/Lo byte words safely (Util.joinInt64 uses `hi << 32`,
	// which is a 32-bit no-op in JS and drops the high word at >= 4 GiB).
	function joinBytes(hi, lo)
	{
		var h = Number(hi) || 0;
		var l = Number(lo) || 0;
		if (h < 0)
		{
			h = 0;
		}
		return h * 4294967296 + (l >>> 0);
	}

	function sizeBytes(group, prefix)
	{
		if (group[prefix + 'Hi'] !== undefined || group[prefix + 'Lo'] !== undefined)
		{
			return joinBytes(group[prefix + 'Hi'], group[prefix + 'Lo']);
		}
		return Math.max(0, (Number(group[prefix + 'MB']) || 0) * 1048576);
	}

	function formatSizeBytes(bytes)
	{
		if (!bytes || bytes <= 0)
		{
			return Util.formatSizeMB(0, 0);
		}
		var sizeMB = bytes / 1048576.0;
		return Util.formatSizeMB(sizeMB, sizeMB < 1024 ? bytes : undefined);
	}

	this.formatRemaining = function(group)
	{
		var remBytes = sizeBytes(group, 'RemainingSize');
		var pausedBytes = sizeBytes(group, 'PausedSize');
		return formatSizeBytes(Math.max(0, remBytes - pausedBytes));
	}

	function isPostProcess(group)
	{
		if (group.postprocess !== undefined)
		{
			return !!group.postprocess;
		}
		return !!(Downloads.statusData[group.Status] && Downloads.statusData[group.Status].PostProcess);
	}

	function isPostPaused(group)
	{
		return !!(typeof Status !== 'undefined' && Status.status && Status.status.PostPaused && (group.MinPriority || 0) < 900);
	}

	this.downloadProgress = function(group, totalsize, remaining)
	{
		var pp = isPostProcess(group);
		var isUrl = group.Kind === 'URL';
		var fileBytes = sizeBytes(group, 'FileSize');
		var remBytes = sizeBytes(group, 'RemainingSize');
		var pausedBytes = sizeBytes(group, 'PausedSize');
		var activeTotal = Math.max(0, fileBytes - pausedBytes);
		var activeRem = Math.max(0, remBytes - pausedBytes);
		var totalText = isUrl ? '' : (totalsize !== undefined && totalsize !== '' ? totalsize : (fileBytes > 0 ? formatSizeBytes(fileBytes) : ''));
		var percent = 0;
		var doneBytes = 0;
		var leftBytes = 0;
		var cls = 'is-idle';
		var active = false;

		if (isUrl)
		{
			percent = 0;
			if (group.Status === 'FETCHING')
			{
				cls = 'is-dl-active';
				active = true;
			}
			else if (group.Status === 'PAUSED')
			{
				cls = 'is-paused';
			}
		}
		else if (pp || group.Status === 'PP_FINISHED')
		{
			if (activeTotal > 0 && activeRem > 0)
			{
				doneBytes = Math.max(0, activeTotal - activeRem);
				leftBytes = activeRem;
				percent = Math.max(0, Math.min(99, Math.round(doneBytes * 100 / activeTotal)));
			}
			else
			{
				doneBytes = fileBytes;
				leftBytes = 0;
				percent = 100;
			}
			cls = percent >= 100 ? 'is-dl-done' : ((group.ActiveDownloads || 0) > 0 ? 'is-dl-active' : 'is-idle');
			active = cls === 'is-dl-active';
		}
		else if (group.Status === 'PAUSED')
		{
			// All remaining files are paused (remBytes === pausedBytes), so measure
			// against full fileBytes rather than (fileBytes - pausedBytes), avoiding
			// NaN% on 0%-paused rows and a false 100% jump on partial paused rows.
			doneBytes = Math.max(0, fileBytes - remBytes);
			leftBytes = Math.max(0, remBytes);
			if (fileBytes > 0)
			{
				percent = Math.max(0, Math.min(100, Math.round(doneBytes * 100 / fileBytes)));
				if (leftBytes > 0 && percent === 100)
				{
					percent = 99;
				}
			}
			cls = 'is-paused';
		}
		else
		{
			if (activeTotal > 0)
			{
				doneBytes = Math.max(0, activeTotal - activeRem);
				leftBytes = activeRem;
				percent = Math.max(0, Math.min(100, Math.round(doneBytes * 100 / activeTotal)));
				if (activeRem > 0 && percent === 100)
				{
					percent = 99;
				}
			}
			else if (fileBytes > 0)
			{
				doneBytes = Math.max(0, fileBytes - remBytes);
				leftBytes = Math.max(0, remBytes);
				percent = Math.max(0, Math.min(100, Math.round(doneBytes * 100 / fileBytes)));
				if (leftBytes > 0 && percent === 100)
				{
					percent = 99;
				}
			}

			if (group.Status === 'DOWNLOADING' || group.Status === 'FETCHING')
			{
				cls = 'is-dl-active';
				active = true;
			}
			else if (percent >= 100)
			{
				cls = 'is-dl-done';
			}
		}

		var leftText = '';
		if (!isUrl && leftBytes > 0 && percent > 0 && percent < 100)
		{
			leftText = formatSizeBytes(leftBytes);
		}

		var metaText = totalText;
		if (totalText && leftText)
		{
			metaText = totalText + ' · ' + leftText;
		}
		var pacedText = isUrl ? '' : DownloadsUI.unpackPacedText(group);
		if (pacedText)
		{
			metaText = metaText ? metaText + ' · ' + pacedText : pacedText;
		}

		var tooltip;
		if (isUrl)
		{
			tooltip = I18n.translate('progress_download') + ': ' + DownloadsUI.buildStatusText(group);
		}
		else if (percent >= 100)
		{
			tooltip = I18n.translate('progress_download_done_tooltip', totalText || formatSizeBytes(fileBytes));
		}
		else if (leftBytes > 0 && doneBytes > 0)
		{
			tooltip = I18n.translate('progress_download_tooltip', String(percent),
				formatSizeBytes(doneBytes), totalText || formatSizeBytes(fileBytes), formatSizeBytes(leftBytes));
		}
		else
		{
			tooltip = I18n.translate('progress_download_queued_tooltip', String(percent), totalText || formatSizeBytes(fileBytes));
		}

		if (pacedText)
		{
			tooltip += ' · ' + pacedText + ': ' + DownloadsUI.unpackPacedHint(group);
		}

		return {
			label: I18n.translate('progress_download'),
			percent: percent,
			na: false,
			cls: cls,
			active: active,
			metaText: metaText,
			tooltip: tooltip
		};
	}

	this.extractProgress = function(group)
	{
		var pp = isPostProcess(group);
		var postPaused = isPostPaused(group);
		var hasContract = typeof group.UnpackState === 'string' && group.UnpackState !== '';
		var directStatus = typeof group.DirectUnpackStatus === 'string' ? group.DirectUnpackStatus : 'NONE';
		var state;
		var permille;
		var doneBytes = 0;
		var totalBytes = 0;

		if (hasContract)
		{
			state = group.UnpackState;
			permille = typeof group.UnpackProgress === 'number' && !isNaN(group.UnpackProgress) ? group.UnpackProgress : -1;
			doneBytes = joinBytes(group.UnpackDoneHi, group.UnpackDoneLo);
			totalBytes = joinBytes(group.UnpackTotalHi, group.UnpackTotalLo);
		}
		else
		{
			// Backwards-compatible fallback for older daemons and legacy fixtures
			var unpackParam = DownloadsUI.parameterValue(group.Parameters, '*Unpack:').toLowerCase();
			var globalUnpack = (typeof Options !== 'undefined' && Options.option) ?
				String(Options.option('Unpack') || 'yes').toLowerCase() : 'yes';
			var disabled = unpackParam === 'no' || (unpackParam === '' && globalUnpack === 'no');

			if (group.Kind === 'URL')
			{
				state = 'NONE';
				permille = -1;
			}
			else if (disabled)
			{
				state = 'DISABLED';
				permille = -1;
			}
			else if (group.UnpackStatus === 'SUCCESS' || directStatus === 'SUCCESS')
			{
				state = 'DONE';
				permille = 1000;
			}
			else if (group.UnpackStatus === 'FAILURE' || group.UnpackStatus === 'SPACE' || group.UnpackStatus === 'PASSWORD')
			{
				state = 'FAILED';
				permille = 0;
			}
			else if (group.Status === 'UNPACKING')
			{
				state = 'RUNNING';
				permille = Math.max(0, Math.min(999, Number(group.PostStageProgress) || 0));
			}
			else
			{
				state = 'QUEUED';
				permille = 0;
			}
		}

		var label = I18n.translate('progress_extract');
		var percent = 0;
		var na = false;
		var cls = 'is-idle';
		var active = false;
		var statusText = '';
		var metaText = '';
		var tooltip = '';

		if (state === 'NONE' || state === 'DISABLED')
		{
			na = true;
			cls = 'is-na';
			if (state === 'DISABLED')
			{
				statusText = I18n.translate('progress_extract_disabled');
				tooltip = I18n.translate('progress_extract_disabled_tooltip');
			}
			else
			{
				statusText = group.Kind === 'URL' ? I18n.translate('progress_extract_na') : I18n.translate('progress_extract_none');
				tooltip = I18n.translate('progress_extract_none_tooltip');
			}
			metaText = statusText;
		}
		else if (state === 'DONE')
		{
			percent = 100;
			cls = 'is-extract-done';
			statusText = I18n.translate('progress_extract_done');
			metaText = doneBytes > 0 ? formatSizeBytes(doneBytes) + ' · ' + statusText : statusText;
		}
		else if (state === 'FAILED')
		{
			percent = permille > 0 ? Math.max(0, Math.min(99, Math.round(permille / 10))) : 0;
			cls = 'is-failed';
			statusText = I18n.translate('progress_extract_failed');
			metaText = statusText;
		}
		else if (state === 'RUNNING')
		{
			// Backend clamps running permille to <= 999; cap display at 99% until verified DONE.
			percent = Math.max(0, Math.min(99, Math.round(Math.max(0, permille) / 10)));
			if ((pp && postPaused) || group.Status === 'PAUSED')
			{
				cls = 'is-paused';
				statusText = I18n.translate('progress_extract_paused');
				metaText = statusText;
			}
			else
			{
				cls = 'is-extract-active';
				active = true;
				var isDirect = directStatus === 'RUNNING' && !pp;
				statusText = I18n.translate(isDirect ? 'progress_extract_direct' : 'progress_extract_unpacking');
				if (isDirect)
				{
					metaText = doneBytes > 0 ? statusText + ' · ' + formatSizeBytes(doneBytes) : statusText;
				}
				else if (doneBytes > 0 && totalBytes > 0)
				{
					metaText = formatSizeBytes(doneBytes) + ' / ' + formatSizeBytes(totalBytes);
				}
				else if (doneBytes > 0)
				{
					metaText = statusText + ' · ' + formatSizeBytes(doneBytes);
				}
				else
				{
					metaText = statusText;
				}
			}
		}
		else if (state === 'WAITING')
		{
			percent = Math.max(0, Math.min(99, Math.round(Math.max(0, permille) / 10)));
			if ((pp && postPaused) || group.Status === 'PAUSED')
			{
				cls = 'is-paused';
				statusText = I18n.translate('progress_extract_paused');
			}
			else
			{
				cls = 'is-extract-waiting';
				statusText = I18n.translate('progress_extract_waiting');
			}
			metaText = statusText;
		}
		else
		{
			// QUEUED (or unknown future state)
			percent = Math.max(0, Math.min(99, Math.round(Math.max(0, permille) / 10)));
			if (directStatus === 'FAILURE')
			{
				cls = 'is-paused';
				statusText = I18n.translate('progress_extract_after_repair');
			}
			else if ((pp && postPaused) || group.Status === 'PAUSED')
			{
				cls = 'is-paused';
				statusText = I18n.translate('progress_extract_paused');
			}
			else
			{
				cls = percent > 0 ? 'is-extract-waiting' : 'is-idle';
				statusText = I18n.translate(group.Status === 'QUEUED' ? 'progress_extract_queued' : 'progress_extract_waiting');
			}
			metaText = statusText;
		}

		if (!na)
		{
			if (totalBytes > 0 && (doneBytes > 0 || state === 'DONE'))
			{
				var shownDone = state === 'DONE' && doneBytes === 0 ? totalBytes : doneBytes;
				tooltip = I18n.translate('progress_extract_bytes_tooltip', String(percent),
					formatSizeBytes(shownDone), formatSizeBytes(totalBytes), statusText);
			}
			else
			{
				tooltip = I18n.translate('progress_extract_tooltip', String(percent), statusText);
			}
			if (group.Status === 'UNPACKING' && group.PostInfoText && group.PostInfoText !== 'NONE')
			{
				tooltip += ' — ' + DownloadsUI.formatProgressLabel(group.PostInfoText);
			}
		}

		return {
			label: label,
			state: state,
			percent: percent,
			na: na,
			cls: cls,
			active: active,
			statusText: statusText,
			metaText: metaText,
			tooltip: tooltip,
			ariaValText: na ? tooltip : (percent + '% (' + statusText + ')')
		};
	}

	function renderProgressLane(lane, kind, eta)
	{
		var hasEta = !!eta;
		var labelHtml = '<span class="progress-label">' +
			'<span class="progress-dot" aria-hidden="true"></span>' +
			'<span class="progress-name">' + Util.textToHtml(lane.label) + '</span>' +
			(lane.na ? '' : ' <span class="progress-pct">' + lane.percent + '%</span>') +
			'</span>';
		var etaHtml = hasEta ? '<span class="progress-eta">' + Util.textToHtml(eta) + '</span>' : '';
		var metaHtml = '<span class="progress-meta">' + Util.textToHtml(lane.metaText) + '</span>';
		var ariaAttrs = 'role="progressbar" aria-label="' + Util.textToAttr(lane.label) + '"';
		if (lane.na)
		{
			ariaAttrs += ' aria-valuetext="' + Util.textToAttr(lane.ariaValText) + '"';
		}
		else
		{
			ariaAttrs += ' aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + lane.percent + '"';
			if (lane.ariaValText)
			{
				ariaAttrs += ' aria-valuetext="' + Util.textToAttr(lane.ariaValText) + '"';
			}
		}
		var fillHtml = lane.na ? '' : '<span class="progress-fill" style="width:' + lane.percent + '%;"></span>';

		return '<div class="progress-lane progress-lane-' + kind + ' ' + lane.cls + (hasEta ? ' has-eta' : '') +
			'" title="' + Util.textToAttr(lane.tooltip) + '">' +
			labelHtml + etaHtml + metaHtml +
			'<div class="progress-track" ' + ariaAttrs + '>' + fillHtml + '</div>' +
			'</div>';
	}

	this.buildProgress = function(group, totalsize, remaining, estimated)
	{
		var dl = DownloadsUI.downloadProgress(group, totalsize, remaining);
		var ex = DownloadsUI.extractProgress(group);
		var eta = UISettings.miniTheme && estimated ? estimated : '';

		return '<div class="progress-block progress-dual">' +
			renderProgressLane(dl, 'download', eta) +
			renderProgressLane(ex, 'extract', '') +
			'</div>';
	}

	this.buildEstimated = function(group)
	{
		if (group.postprocess)
		{
			if (group.PostStageProgress > 0)
			{
				return Util.formatTimeLeft(group.PostStageTimeSec / group.PostStageProgress * (1000 - group.PostStageProgress));
			}
		}
		else if (group.Status !== 'PAUSED' && Status.status.DownloadRate > 0)
		{
			return Util.formatTimeLeft((group.RemainingSizeMB-group.PausedSizeMB)*1024/(Status.status.DownloadRate/1024));
		}

		return '';
	}

	this.formatProgressLabel = function(text)
	{
		if (text === 'Awaiting additional par-files')
		{
			return I18n.translate('progress_awaiting_par_files');
		}

		return text;
	}

	this.buildProgressLabel = function(group, maxWidth)
	{
		var text = '';
		var pp = isPostProcess(group);
		if (pp && !isPostPaused(group))
		{
			var raw = (group.PostInfoText && group.PostInfoText !== 'NONE') ?
				DownloadsUI.formatProgressLabel(group.PostInfoText) : '';
			switch (group.Status)
			{
				case "LOADING_PARS":
				case "VERIFYING_SOURCES":
				case "REPAIRING":
				case "VERIFYING_REPAIRED":
				case "STREAM_REPAIRING":
				case "RENAMING":
				case "POST_UNPACK_RENAMING":
				case "POST_DOWNLOAD_RENAMING":
				case "MOVING":
				case "EXECUTING_SCRIPT":
					text = raw;
					if (group.PostStageProgress > 0)
					{
						var stagePct = Math.max(0, Math.min(100, Math.round(group.PostStageProgress / 10)));
						if (text === '')
						{
							text = DownloadsUI.buildStatusText(group);
						}
						if (text.indexOf('%') === -1)
						{
							text += ' · ' + stagePct + '%';
						}
					}
					break;
				case "UNPACKING":
					text = raw;
					break;
			}
		}

		// the text holds file and archive names from the nzb
		return text !== '' ? ' <span class="label label-success label-inline" style="max-width:' +
			maxWidth +'px">' + Util.textToHtml(text) + '</span>' : '';
	}

	this.buildPriorityText = function(priority)
	{
		switch (priority)
		{
			case 0: return '';
			case 900: return I18n.translate('priority_force').toLowerCase() + ' ' + I18n.translate('edit_priority').toLowerCase();
			case 100: return I18n.translate('priority_very_high').toLowerCase() + ' ' + I18n.translate('edit_priority').toLowerCase();
			case 50: return I18n.translate('priority_high').toLowerCase() + ' ' + I18n.translate('edit_priority').toLowerCase();
			case -50: return I18n.translate('priority_low').toLowerCase() + ' ' + I18n.translate('edit_priority').toLowerCase();
			case -100: return I18n.translate('priority_very_low').toLowerCase() + ' ' + I18n.translate('edit_priority').toLowerCase();
			default: return I18n.translate('edit_priority') + ': ' + priority;
		}
	}

	this.buildPriority = function(group)
	{
		var priority = group.MaxPriority;
		var text;

		if (priority >= 900) text = ' <div class="icon-circle-red" title="' + I18n.translate('priority_force') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';
		else if (priority > 50) text = ' <div class="icon-ring-fill-red" title="' + I18n.translate('priority_very_high') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';
		else if (priority > 0) text = ' <div class="icon-ring-red" title="' + I18n.translate('priority_high') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';
		else if (priority == 0) text = ' <div class="icon-ring-ltgrey" title="' + I18n.translate('priority_normal') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';
		else if (priority >= -50) text = ' <div class="icon-ring-blue" title="' + I18n.translate('priority_low') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';
		else text = ' <div class="icon-ring-fill-blue" title="' + I18n.translate('priority_very_low') + ' ' + I18n.translate('edit_priority').toLowerCase() + '"></div>';

		if ([900, 100, 50, 0, -50, -100].indexOf(priority) == -1)
		{
			text = text.replace(I18n.translate('edit_priority').toLowerCase(), I18n.translate('edit_priority').toLowerCase() + ' (' + priority + ')');
		}

		return text;
	}

	// Whether a download is actually encrypted (verified archive encryption,
	// never inferred solely from *Unpack:Password being set).
	this.isEncrypted = function(item)
	{
		if (!item || typeof item !== 'object')
		{
			return false;
		}
		// Backwards compatibility if a caller passes a Parameters array directly
		if (Array.isArray(item))
		{
			var arrArch = DownloadsUI.parameterValue(item, 'ArchiveEncrypted').toLowerCase();
			if (arrArch === 'no')
			{
				return false;
			}
			if (arrArch === 'yes')
			{
				return true;
			}
			var arrKind = DownloadsUI.parameterValue(item, 'DupeCopyKind').toLowerCase();
			if (arrKind === 'borrowable')
			{
				return false;
			}
			return arrKind === 'borrowable-encrypted' ||
				DownloadsUI.parameterValue(item, 'DupeLocked').toLowerCase() === 'yes' ||
				DownloadsUI.parameterValue(item, 'DupeEncrypted7z').toLowerCase() === 'yes';
		}
		if (item.Kind === 'URL' || item.Kind === 'DUP')
		{
			return false;
		}
		if (item.UnpackStatus === 'PASSWORD' || item.Status === 'WARNING/PASSWORD')
		{
			return true;
		}
		if (typeof item.Encrypted === 'boolean')
		{
			return item.Encrypted;
		}
		var params = item.Parameters || [];
		var archEnc = DownloadsUI.parameterValue(params, 'ArchiveEncrypted').toLowerCase();
		if (archEnc === 'no')
		{
			return false;
		}
		if (archEnc === 'yes')
		{
			return true;
		}
		if (item.UnpackState === 'NONE')
		{
			return false;
		}
		var copyKind = DownloadsUI.parameterValue(params, 'DupeCopyKind').toLowerCase();
		if (copyKind === 'borrowable')
		{
			return false;
		}
		return copyKind === 'borrowable-encrypted' ||
			DownloadsUI.parameterValue(params, 'DupeLocked').toLowerCase() === 'yes' ||
			DownloadsUI.parameterValue(params, 'DupeEncrypted7z').toLowerCase() === 'yes';
	}

	this.buildEncryptedLabel = function(item)
	{
		if (!DownloadsUI.isEncrypted(item))
		{
			return '';
		}
		var params = Array.isArray(item) ? item : (item && item.Parameters ? item.Parameters : []);
		var hasPassword = DownloadsUI.parameterValue(params, '*Unpack:Password') !== '';
		var tip = I18n.translate(hasPassword ? 'desc_encrypted_with_password' : 'desc_encrypted');
		return ' <span class="label label-info" title="' + Util.textToAttr(tip) + '">' +
			I18n.translate('label_encrypted') + '</span>';
	}

	// F16: the fleets in the queue, by key: copies grouped by name the daemon
	// holds or orders (DupeHeld, DupeProbing, DupeFleetOrder). The leader is
	// the primary (order 0), else the copy with the best score while every
	// copy is being probed; the others follow in the daemon's failover order.
	//
	// Every other copy under a queued download's DupeKey joins its list too,
	// the way the daemon finds donors and failover copies
	// (dupefallback.rs collect_donors_host, dupecoord.rs same_name_or_key: the
	// key ignoring ASCII case): copies in History (DELETED/DUPE backups first,
	// in the daemon's donor order, then failed or finished ones) and, for a
	// download that is no fleet, its queued siblings. History is indexed by
	// key once per call, never scanned per row.
	//   history: the History reply (History.items), may be missing.
	// Returns { byKey, byId (fleets of 2+ queued copies, as before),
	//   copiesById (the list of a download that is no such fleet's member and
	//   has another copy) }.
	this.buildFleets = function(groups, history)
	{
		var byKey = {};
		var keys = [];
		var queuedByKey = {};
		for (var i = 0; i < groups.length; i++)
		{
			var g = groups[i];
			var copyKey = DownloadsUI.copyKey(g);
			if (copyKey)
			{
				(queuedByKey[copyKey] = queuedByKey[copyKey] || []).push(g);
			}
			var key = DownloadsUI.fleetKey(g);
			if (!key)
			{
				continue;
			}
			if (!byKey[key])
			{
				byKey[key] = { key: key, members: [], leader: null };
				keys.push(key);
			}
			byKey[key].members.push(g);
		}
		var inHistory = DownloadsUI.historyCopies(history, queuedByKey);
		var byId = {};
		keys.forEach(function(key)
		{
			var fleet = byKey[key];
			fleet.members.sort(function(a, b)
			{
				var oa = DownloadsUI.fleetOrder(a), ob = DownloadsUI.fleetOrder(b);
				if (oa !== ob) return oa - ob;
				return (b.DupeScore || 0) - (a.DupeScore || 0) || a.NZBID - b.NZBID;
			});
			fleet.leader = fleet.members[0];
			fleet.probing = fleet.members.some(function(m) { return DownloadsUI.fleetFlag(m, 'DupeProbing'); });
			fleet.members.forEach(function(m) { byId[m.NZBID] = fleet; });
			fleet.members = fleet.members.concat(inHistory[key] || []);
		});
		var copiesById = {};
		Object.keys(queuedByKey).forEach(function(key)
		{
			var queued = queuedByKey[key];
			var hist = inHistory[key] || [];
			queued.forEach(function(g)
			{
				var fleet = byId[g.NZBID];
				if ((fleet && fleet.members.length > 1) || queued.length + hist.length < 2)
				{
					return;
				}
				// the download itself first, its queued siblings in queue order,
				// then the copies in History
				var members = [g].concat(queued.filter(function(o) { return o !== g; }), hist);
				copiesById[g.NZBID] = { key: key, members: members, leader: g, probing: false, plain: true };
			});
		});
		return { byKey: byKey, byId: byId, copiesById: copiesById };
	}

	// the DupeKey a copy is matched by, ASCII letters lowercased (the daemon
	// folds ASCII case only, queuecoord.rs strcasecmp_bytes); '' for none or a URL
	this.copyKey = function(item)
	{
		var key = String(item.DupeKey || '');
		return key && item.Kind !== 'URL' ? key.replace(/[A-Z]/g, function(c) { return c.toLowerCase(); }) : '';
	}

	// History's NZB copies of the queued keys, by key, in the order they are
	// listed: DELETED/DUPE backups first (the copies failover and donor search
	// take), ranked as dupefallback.rs compare_donor_ranks ranks donors (twins
	// first, by alive share; the others by DupeCopyKind; then score, then ID);
	// then every other History copy,
	// newest first. Each copy is marked `inHistory`.
	this.historyCopies = function(history, queuedByKey)
	{
		var out = {};
		for (var i = 0; history && i < history.length; i++)
		{
			var h = history[i];
			if (h.Kind !== 'NZB')
			{
				continue;
			}
			var key = DownloadsUI.copyKey(h);
			if (key && queuedByKey[key])
			{
				h.inHistory = true;
				(out[key] = out[key] || []).push(h);
			}
		}
		Object.keys(out).forEach(function(key)
		{
			out[key].sort(function(a, b)
			{
				var ba = DownloadsUI.historyBackup(a) ? 0 : 1, bb = DownloadsUI.historyBackup(b) ? 0 : 1;
				if (ba !== bb) return ba - bb;
				if (ba === 1) return (b.HistoryTime || 0) - (a.HistoryTime || 0) || b.NZBID - a.NZBID;
				var ra = donorRank(a), rb = donorRank(b);
				if (ra !== rb) return ra - rb;
				// twins by alive share (DupeAlive, dupecoord.rs alive_permille_host)
				if (ra === 0 && alivePermille(a) !== alivePermille(b)) return alivePermille(b) - alivePermille(a);
				return (b.DupeScore || 0) - (a.DupeScore || 0) || a.NZBID - b.NZBID;
			});
		});
		return out;
	}

	// DupeAlive in permille, -1 when not measured
	function alivePermille(item)
	{
		var v = parseFloat(DownloadsUI.parameterValue(item.Parameters, 'DupeAlive'));
		return isNaN(v) ? -1 : Math.round(Math.min(Math.max(v, 0), 100) * 10);
	}

	// a copy waiting in History as a backup (failover and donor search take it)
	this.historyBackup = function(item)
	{
		return item.Status === 'DELETED/DUPE';
	}

	// donorkind.rs DonorKind order: twin, borrowable, borrowable-encrypted,
	// not known, unborrowable
	function donorRank(item)
	{
		var kind = DownloadsUI.parameterValue(item.Parameters, 'DupeKind');
		var copyKind = DownloadsUI.parameterValue(item.Parameters, 'DupeCopyKind');
		if (kind === 'twin' || /^twin:\d+\/\d+$/.test(kind) || copyKind === 'twin') return 0;
		return { 'borrowable': 1, 'borrowable-encrypted': 2, 'unborrowable': 4 }[copyKind] || 3;
	}

	this.fleetKey = function(group)
	{
		var key = String(group.DupeKey || '');
		if (!/^dupes:./i.test(key) || group.Kind === 'URL')
		{
			return '';
		}
		var p = group.Parameters;
		if (DownloadsUI.parameterValue(p, 'DupeFleetOrder') === '' && !DownloadsUI.fleetFlag(group, 'DupeHeld') &&
			!DownloadsUI.fleetFlag(group, 'DupeProbing'))
		{
			return '';
		}
		return key.toLowerCase();
	}

	this.fleetFlag = function(group, name)
	{
		return DownloadsUI.parameterValue(group.Parameters, name).toLowerCase() === 'yes';
	}

	// the copy's place: 0 the primary, then the failover order; a copy not
	// ordered yet (probing) after the ordered ones, a held copy after a free one
	this.fleetOrder = function(group)
	{
		var order = parseInt(DownloadsUI.parameterValue(group.Parameters, 'DupeFleetOrder'), 10);
		if (!isNaN(order))
		{
			return order;
		}
		return DownloadsUI.fleetFlag(group, 'DupeHeld') ? 100000 : 50000;
	}

	function fleetOpenState()
	{
		try
		{
			var raw = window.localStorage.getItem('DownloadsFleetOpen');
			var parsed = raw ? JSON.parse(raw) : {};
			return parsed && typeof parsed === 'object' ? parsed : {};
		}
		catch (e)
		{
			return {};
		}
	}

	// open or closed per viewer, remembered in localStorage; closed by default
	this.fleetOpen = function(key)
	{
		return isFleetOpen(key);
	}

	this.toggleFleet = function(key)
	{
		var state = fleetOpenState();
		if (state[key])
		{
			delete state[key];
		}
		else
		{
			state[key] = true;
		}
		try
		{
			window.localStorage.setItem('DownloadsFleetOpen', JSON.stringify(state));
		}
		catch (e)
		{
			// private window or blocked storage: open only for this page
		}
		openFallback[key] = !!state[key];
	}
	var openFallback = {};

	function isFleetOpen(key)
	{
		var stored = fleetOpenState();
		if (Object.prototype.hasOwnProperty.call(openFallback, key) && !storageWorks())
		{
			return openFallback[key];
		}
		return stored[key] === true;
	}

	function storageWorks()
	{
		try
		{
			var probe = '__fleet_probe__';
			window.localStorage.setItem(probe, '1');
			window.localStorage.removeItem(probe);
			return true;
		}
		catch (e)
		{
			return false;
		}
	}

	// what a member is: twin, alt, container, locked, unverified or dead, and
	// how much of it is alive
	this.fleetMemberLabel = function(group)
	{
		var p = group.Parameters;
		var parts = [];
		var kind = DownloadsUI.parameterValue(p, 'DupeKind');
		if (kind === 'twin' || /^twin:\d+\/\d+$/.test(kind) || DownloadsUI.parameterValue(p, 'DupeCopyKind') === 'twin')
		{
			parts.push(I18n.translate('fleet_label_twin'));
		}
		else if (kind === 'alt')
		{
			parts.push(I18n.translate('fleet_label_alt'));
		}
		else if (kind === 'container')
		{
			parts.push(I18n.translate('fleet_label_container'));
		}
		else if (kind === 'other')
		{
			parts.push(I18n.translate('fleet_label_other'));
		}
		if (DownloadsUI.fleetLocked(group))
		{
			parts.push(I18n.translate('fleet_label_locked'));
		}
		if (DownloadsUI.fleetFlag(group, 'DupeProbing'))
		{
			return { text: parts.join(' · '), cls: 'fleet-sub-probing' };
		}
		var parked = parseFloat(DownloadsUI.parameterValue(p, 'DupeParked'));
		var probed = DownloadsUI.probedAlive(p);
		var alive = !isNaN(parked) ? parked : probed >= 0 ? probed / 10 : -1;
		// never probed, but downloaded in part: the share of its tried articles
		if (alive < 0 && (group.SuccessArticles || 0) + (group.FailedArticles || 0) > 0)
		{
			alive = DownloadsUI.shownHealth(group) / 10;
		}
		var cls = 'is-good';
		// how many sampled articles the probe's share rests on ("0/40"), and
		// whether its check was cut at the copy's budget (a less sure share)
		var sample = isNaN(parked) ? DownloadsUI.parameterValue(p, 'DupeAliveSample') : '';
		var cut = sample !== '' && DownloadsUI.fleetFlag(group, 'DupeAliveCut');
		if (alive < 0)
		{
			parts.push(I18n.translate('fleet_label_unverified'));
			cls = 'is-unknown';
		}
		else if (alive <= 0)
		{
			parts.push(sample !== '' ? I18n.translate('fleet_label_dead_sampled', sample) : I18n.translate('fleet_label_dead'));
			cls = 'is-bad';
		}
		else
		{
			parts.push(cut ? I18n.translate('fleet_label_alive_cut', alive.toFixed(1), sample) :
				I18n.translate('fleet_label_alive', alive.toFixed(1)));
			cls = alive >= 97.5 ? 'is-good' : 'is-warn';
		}
		var lends = DownloadsUI.borrowLabel(group);
		if (lends)
		{
			parts.push(lends);
		}
		return { text: parts.join(' · '), cls: cls };
	}

	// whether a copy can lend by range (DupeCopyKind, donorkind.rs); a twin
	// lends article by article and its kind says so already
	this.borrowLabel = function(group)
	{
		switch (DownloadsUI.parameterValue(group.Parameters, 'DupeCopyKind'))
		{
			case 'borrowable': return I18n.translate('fleet_label_borrowable');
			case 'borrowable-encrypted': return I18n.translate('fleet_label_borrowable_encrypted');
			case 'unborrowable': return I18n.translate('fleet_label_unborrowable');
		}
		return '';
	}

	this.fleetMemberState = function(group)
	{
		if (group.inHistory)
		{
			return DownloadsUI.historyBackup(group) ? I18n.translate('fleet_state_history_backup') :
				HistoryUI.buildStatusText(group) + ' · ' + I18n.translate('fleet_in_history');
		}
		if (!DownloadsUI.fleetKey(group))
		{
			// a download that is no fleet member: its queue status
			return DownloadsUI.buildStatusText(group);
		}
		if (DownloadsUI.fleetFlag(group, 'DupeProbing'))
		{
			return I18n.translate('fleet_state_probing');
		}
		if (DownloadsUI.fleetFlag(group, 'DupeHeld'))
		{
			return I18n.translate(DownloadsUI.parameterValue(group.Parameters, 'DupeParked') !== '' ?
				'fleet_state_parked' : 'fleet_state_held');
		}
		return group.Status === 'PAUSED' ? I18n.translate('fleet_state_paused') : I18n.translate('fleet_state_downloading');
	}

	// locked as the daemon rules it (donorkind::locked): archive headers
	// encrypted and no password at hand, neither its own nor UnpackPassFile
	this.fleetLocked = function(group)
	{
		var p = group.Parameters;
		var passFile = typeof Options !== 'undefined' && Options.option ? String(Options.option('UnpackPassFile') || '') : '';
		return DownloadsUI.parameterValue(p, 'DupeLocked').toLowerCase() === 'yes' &&
			DownloadsUI.parameterValue(p, '*Unpack:Password') === '' && passFile.trim() === '';
	}

	// whether failover can take the copy: not probing, not dead or tried, not locked
	this.fleetPickable = function(group)
	{
		var p = group.Parameters;
		if (DownloadsUI.fleetFlag(group, 'DupeProbing') || DownloadsUI.parameterValue(p, 'DupeParked') !== '')
		{
			return false;
		}
		if (DownloadsUI.fleetLocked(group))
		{
			return false;
		}
		var alive = parseFloat(DownloadsUI.parameterValue(p, 'DupeAlive'));
		return isNaN(alive) || alive > 0;
	}

	// `leader`: the download whose row the list is under
	this.fleetPosition = function(group, leader)
	{
		if (group.inHistory)
		{
			return DownloadsUI.historyBackup(group) ? I18n.translate('fleet_pos_backup') : I18n.translate('fleet_in_history');
		}
		if (leader && !DownloadsUI.fleetKey(group))
		{
			// no fleet: the row's own download is the copy downloading for the
			// key, a queued sibling one more copy in the queue
			return group === leader ? I18n.translate('fleet_pos_primary') : I18n.translate('fleet_pos_queued');
		}
		var order = parseInt(DownloadsUI.parameterValue(group.Parameters, 'DupeFleetOrder'), 10);
		if (DownloadsUI.fleetFlag(group, 'DupeProbing') || isNaN(order))
		{
			return '…';
		}
		// "next" only on the copy failover takes (the daemon orders it first)
		return order === 0 ? I18n.translate('fleet_pos_primary') :
			order === 1 && DownloadsUI.fleetPickable(group) ? I18n.translate('fleet_pos_next') : String(order);
	}

	// the collapse toggle with "+N copies" and, opened, every member in order
	this.buildFleetRow = function(fleet)
	{
		if (!fleet)
		{
			return '';
		}
		var open = isFleetOpen(fleet.key);
		var others = fleet.members.length - 1;
		var html = ' <a href="#" class="fleet-toggle' + (open ? ' is-open' : '') + '" data-fleet-key="' + Util.textToAttr(fleet.key) +
			'" role="button" aria-expanded="' + (open ? 'true' : 'false') + '" title="' +
			Util.textToAttr(I18n.translate(fleet.plain ? 'fleet_toggle_hint_copies' : 'fleet_toggle_hint')) + '">' +
			'<i class="material-icon" aria-hidden="true">' + (open ? 'expand_more' : 'chevron_right') + '</i>' +
			Util.textToHtml(I18n.translate(others === 1 ? 'fleet_toggle_copy' : 'fleet_toggle_copies', String(others))) +
			(fleet.probing ? ' · ' + Util.textToHtml(I18n.translate('fleet_state_probing')) : '') + '</a>';
		if (!open)
		{
			return html;
		}
		var rows = fleet.members.map(function(m)
		{
			var label = DownloadsUI.fleetMemberLabel(m);
			// never a {{password}} on screen (releasename.rs without_password)
			var name = DupeGroup.withoutPassword(Util.displayNZBName(m, m.NZBNicename || m.NZBName || m.Name));
			var source = m.inHistory ? 'history' : 'queue';
			return '<li class="fleet-sub' + (m.inHistory ? ' is-history' : '') + '" data-nzbid="' + m.NZBID + '" data-fleet-source="' + source +
				'" data-fleet-order="' + Util.textToAttr(DownloadsUI.parameterValue(m.Parameters, 'DupeFleetOrder')) + '">' +
				'<span class="fleet-sub-pos">' + Util.textToHtml(DownloadsUI.fleetPosition(m, fleet.leader)) + '</span>' +
				'<a href="#" class="fleet-sub-name" data-nzbid="' + m.NZBID + '" data-fleet-source="' + source + '" title="' + Util.textToAttr(name) + '">' + Util.textToHtml(name) + '</a>' +
				(label.text ? '<span class="fleet-sub-label ' + label.cls + '">' + Util.textToHtml(label.text) + '</span>' : '') +
				'<span class="fleet-sub-state">' + Util.textToHtml(DownloadsUI.fleetMemberState(m)) + '</span></li>';
		});
		return html + '<ul class="fleet-sublist">' + rows.join('') + '</ul>';
	}

	this.parameterValue = function(parameters, name)
	{
		for (var i = 0; parameters && i < parameters.length; i++)
		{
			if (parameters[i].Name.toLowerCase() === name.toLowerCase())
			{
				return parameters[i].Value;
			}
		}
		return '';
	}

	// the twin group of a posting: the first characters of its fingerprint (postings
	// with byte-identical files share it), in a colour taken from it
	this.buildTwinGroupLabel = function(parameters, primary)
	{
		var print = DownloadsUI.parameterValue(parameters, 'DupeFiles');
		if (!/^[0-9a-f]{16}-[0-9]+$/.test(print))
		{
			return '';
		}
		var hue = parseInt(print.substring(0, 6), 16) % 360;
		// TWIN-/ALT- of the primary, PRIMARY- on the primary itself
		var kind = DownloadsUI.parameterValue(parameters, 'DupeKind');
		// a near-twin says how many of the primary's files it holds: "TWIN 154/156-"
		var near = /^twin:(\d+\/\d+)$/.exec(kind);
		var prefix = kind === 'twin' ? 'TWIN-' : near ? 'TWIN ' + near[1] + '-' : kind === 'alt' ? 'ALT-' : primary ? 'PRIMARY-' : '';
		var style = ' style="background-color: hsl(' + hue + ', 45%, 40%)"';
		var label = ' <span class="label"' + style + ' title="' +
			Util.textToAttr(I18n.translate('desc_twin_group', print)) + '">' + prefix + print.substring(0, 6) + '</span>';
		// a primary that has twins in its fleet (DupeCopyKind) gets a TWIN tag beside it
		if (primary && !kind && DownloadsUI.parameterValue(parameters, 'DupeCopyKind') === 'twin')
		{
			label += ' <span class="label"' + style + '>TWIN</span>';
		}
		return label;
	}

	// "dupe score: N | H%", coloured by the health: green 95-100%, yellow 85-95%, red below
	// The health a download was judged on: the projection over the articles tried
	// (DupeProjected, or DupeParked once it was kept as a donor) when it was judged
	// from a sample, else its Health, which counts every untried article as good.
	// The one health every list, dialog and panel shows (permille). For a copy
	// that has not fetched an article yet, the health check's sample (DupeHealth,
	// DupeAlive: the better of the two, as any alive article makes a donor).
	this.shownHealth = function(item)
	{
		var projected = DownloadsUI.parameterValue(item.Parameters, 'DupeProjected') ||
			DownloadsUI.parameterValue(item.Parameters, 'DupeParked');
		if (projected !== '' && !isNaN(parseFloat(projected)))
		{
			return Math.round(parseFloat(projected) * 10);
		}
		if ((item.SuccessArticles || 0) + (item.FailedArticles || 0) > 0)
		{
			return item.Health;
		}
		var best = DownloadsUI.probedAlive(item.Parameters);
		return best >= 0 ? best : item.Health;
	}

	// The alive share the health check measured (permille), or -1 when none.
	this.probedAlive = function(parameters)
	{
		var best = -1;
		['DupeHealth', 'DupeAlive'].forEach(function(name)
		{
			var percent = parseFloat(DownloadsUI.parameterValue(parameters, name));
			if (!isNaN(percent))
			{
				best = Math.max(best, Math.round(Math.min(Math.max(percent, 0), 100) * 10));
			}
		});
		return best;
	}

	this.healthText = function(item)
	{
		var shown = DownloadsUI.shownHealth(item);
		return shown !== item.Health ?
			I18n.translate('status_projected_health', (Math.floor(shown) / 10).toFixed(1)) :
			I18n.translate('status_health', Math.floor(item.Health / 10));
	}

	// A backup of a fleet waiting in history: its alive share, measured by the
	// fleet's check (DupeAlive) or by its own download when it was kept as a donor
	// after its health check (DupeParked); dead when nothing of it is alive.
	this.buildDonorLabel = function(parameters)
	{
		var parked = parseFloat(DownloadsUI.parameterValue(parameters, 'DupeParked'));
		var probed = DownloadsUI.probedAlive(parameters);
		if (isNaN(parked) && probed < 0)
		{
			return '';
		}
		// any alive article makes a donor: dead only when nothing measured is alive
		var alive = Math.max(isNaN(parked) ? -1 : parked, probed / 10);
		return alive > 0 ?
			' <span class="label label-warning">' + Util.textToHtml(I18n.translate('label_donor_alive', alive.toFixed(1))) + '</span>' :
			' <span class="label label-important">' + Util.textToHtml(I18n.translate('label_donor_dead')) + '</span>';
	}

	// `queued`: a download in Downloads, whose fleet's live order counts
	this.buildDupeScoreLabel = function(dupeScore, health, parameters, queued)
	{
		if (!dupeScore)
		{
			return '';
		}
		var rank = DownloadsUI.parameterValue(parameters, 'DupeFleet');
		if (rank !== '')
		{
			// a fleet member: its place in the fleet and the health it was judged
			// on, not a score that only orders the copies
			var shown = Math.floor(health) / 10;
			var fcls = shown >= 95 ? 'label-success' : shown >= 50 ? 'label-warning' : 'label-important';
			// DupeFleet is the rank the probe gave when the copy was added; in
			// Downloads the fleet's live order (DupeFleetOrder) replaces it, so a
			// copy released by a failover shows "primary", not its old "#2"
			var order = queued ? DownloadsUI.parameterValue(parameters, 'DupeFleetOrder') : '';
			if (order !== '' && !isNaN(parseInt(order, 10)))
			{
				var place = DownloadsUI.fleetPosition({ Parameters: parameters });
				return ' <span class="label ' + fcls + '" title="' + Util.textToAttr(I18n.translate('desc_fleet_place')) + '">' +
					Util.textToHtml(I18n.translate('label_fleet_place', place, shown.toFixed(1))) + '</span>';
			}
			return ' <span class="label ' + fcls + '" title="' + Util.textToAttr(I18n.translate('desc_fleet_rank')) + '">' +
				Util.textToHtml(I18n.translate('label_fleet_rank', rank, shown.toFixed(1))) + '</span>';
		}
		var percent = Math.floor(health) / 10;
		var cls = percent >= 95 ? 'label-success' : percent >= 85 ? 'label-warning' : 'label-important';
		return ' <span class="label ' + cls + '" title="' + Util.textToAttr(I18n.translate('desc_dupe_score')) + '">' +
			Util.textToHtml(I18n.translate('label_dupe_score', String(dupeScore), percent.toFixed(1))) + '</span>';
	}

	this.buildBackupLabel = function(group)
	{
		var backup = '';
		var backupPercent = calcBackupPercent(group);
		if (backupPercent > 0)
		{
			var percentStr = (backupPercent < 10 ? Util.round1(backupPercent) : Util.round0(backupPercent));
			backup = ' <a href="#" data-nzbid="' + group.NZBID + '" data-area="backup" class="badge-link"><span class="label label-warning" title="' + 
				I18n.translate('desc_backup_servers') + '">' + I18n.translate('label_backup_percent', percentStr) + '</span> ';
		}
		return backup;
	}

	function calcBackupPercent(group)
	{
		var downloadedArticles = group.SuccessArticles + group.FailedArticles;
		if (downloadedArticles === 0)
		{
			return 0;
		}

		if (minLevel === null)
		{
			if (!Status.status || !Status.status.NewsServers)
			{
				return 0;
			}
			for (var i=0; i < Status.status.NewsServers.length; i++)
			{
				var server = Status.status.NewsServers[i];
				var level = serverLevel(server.ID);
				if (minLevel === null || minLevel > level)
				{
					minLevel = level;
				}
			}
		}

		var backupArticles = 0;
		for (var j=0; j < group.ServerStats.length; j++)
		{
			var stat = group.ServerStats[j];
			var level = serverLevel(stat.ServerID);
			if (level > minLevel && stat.SuccessArticles > 0)
			{
				backupArticles += stat.SuccessArticles;
			}
		}

		var backupPercent = 0;
		if (backupArticles > 0)
		{
			backupPercent = backupArticles * 100.0 / downloadedArticles;
		}
		return backupPercent;
	}

	function formatDupeText(dupeKey, dupeScore, dupeMode)
	{
		dupeKey = dupeKey.replace('rageid=', '');
		dupeKey = dupeKey.replace('tvdbid=', '');
		dupeKey = dupeKey.replace('tvmazeid=', '');
		dupeKey = dupeKey.replace('imdb=', '');
		dupeKey = dupeKey.replace('series=', '');
		dupeKey = dupeKey.replace('nzb=', '#');
		dupeKey = dupeKey === '' ? 'title' : dupeKey;
		return dupeKey;
	}

	this.buildDupeText = function(dupeKey, dupeScore, dupeMode)
	{
		if (dupeCheck == null)
		{
			dupeCheck = Options.option('DupeCheck') === 'yes';
		}

		if (dupeCheck && dupeKey != '' && UISettings.dupeBadges)
		{
			return formatDupeText(dupeKey, dupeScore, dupeMode);
		}
		else
		{
			return '';
		}
	}

	this.buildDupe = function(dupeKey, dupeScore, dupeMode)
	{
		if (dupeCheck == null)
		{
			dupeCheck = Options.option('DupeCheck') === 'yes';
		}

		if (dupeCheck && dupeKey != '' && UISettings.dupeBadges)
		{
			// the dupe key comes from indexers: escaped for the attribute and the text
			return ' <span class="label' + (dupeMode === 'FORCE' ? ' label-important' : '') +
				'" title="' + Util.textToAttr(I18n.translate('desc_duplicate_key', dupeKey) +
				(dupeScore !== 0 ? '; score: ' + dupeScore : '') +
				(dupeMode !== 'SCORE' ? '; mode: ' + dupeMode.toLowerCase() : '')) +
				'">' + Util.textToHtml(formatDupeText(dupeKey, dupeScore, dupeMode)) + '</span> ';
		}
		else
		{
			return '';
		}
	}

	this.resetCategoryColumnWidth = function()
	{
		categoryColumnWidth = null;
	}

	this.calcCategoryColumnWidth = function()
	{
		if (categoryColumnWidth === null)
		{
			if (typeof Options === 'undefined' || !Options.options)
			{
				return '60px';
			}

			var widthHelper = $('<div></div>').css({'position': 'absolute', 'float': 'left', 'white-space': 'nowrap', 'visibility': 'hidden'}).appendTo($('body'));

			// default (min) width
			var width = 60;

			for (var i = 1; ; i++)
			{
				var opt = Options.option('Category' + i + '.Name');
				if (!opt)
				{
					break;
				}
				widthHelper.text(opt);
				var catWidth = widthHelper.width();
				width = Math.max(width, catWidth);
			}

			widthHelper.remove();

			categoryColumnWidth = (width + 8) + 'px';
		}

		return categoryColumnWidth;
	}

	this.buildDNZBLinks = function(parameters, prefix)
	{
		$('.' + prefix).hide();
		var hasItems = false;

		for (var i=0; i < parameters.length; i++)
		{
			var param = parameters[i];
			if (param.Name.substr(0, 6) === '*DNZB:')
			{
				var linkName = param.Name.substr(6, 100);
				var $paramLink = $('#' + prefix + '_' + linkName);
				if($paramLink.length > 0)
				{
					// an indexer's link: only web addresses (a "javascript:" one ran
					// in the page when clicked)
					if (/^https?:\/\//i.test(param.Value))
					{
						$paramLink.attr('href', param.Value);
						$paramLink.attr('rel', 'noopener noreferrer');
						$paramLink.show();
						hasItems = true;
					}
				}
			}
		}

		Util.show('#' + prefix + '_Section', hasItems);
	}

	this.deleteConfirm = function(actionCallback, multi, hasNzb, hasUrl, selCount)
	{
		var dupeCheck = Options.option('DupeCheck') === 'yes';
		var history = Options.option('KeepHistory') !== '0';
		var dialog = null;

		function init(_dialog)
		{
			dialog = _dialog;

			if (!multi)
			{
				var html = $('#ConfirmDialog_Text').html();
				html = html.replace(/downloads/g, 'download');
				$('#ConfirmDialog_Text').html(html);
			}

			$('#DownloadsDeleteConfirmDialog_DeletePark', dialog).prop('checked', true);
			$('#DownloadsDeleteConfirmDialog_DeleteDirect', dialog).prop('checked', false);
			$('#DownloadsDeleteConfirmDialog_DeleteDupe', dialog).prop('checked', false);
			$('#DownloadsDeleteConfirmDialog_DeleteFinal', dialog).prop('checked', false);
			Util.show($('#DownloadsDeleteConfirmDialog_Options', dialog), history);
			Util.show($('#DownloadsDeleteConfirmDialog_Simple', dialog), !history);
			Util.show($('#DownloadsDeleteConfirmDialog_DeleteDupe,#DownloadsDeleteConfirmDialog_DeleteDupeLabel', dialog), dupeCheck && hasNzb);
			Util.show('#ConfirmDialog_Help', history && dupeCheck && hasNzb);
		};

		function action()
		{
			var deletePark = $('#DownloadsDeleteConfirmDialog_DeletePark', dialog).is(':checked');
			var deleteDirect = $('#DownloadsDeleteConfirmDialog_DeleteDirect', dialog).is(':checked');
			var deleteDupe = $('#DownloadsDeleteConfirmDialog_DeleteDupe', dialog).is(':checked');
			//var deleteFinal = $('#DownloadsDeleteConfirmDialog_DeleteFinal', dialog).is(':checked');
			var command = deletePark ? "GroupParkDelete" : (deleteDirect ? 'GroupDelete' : (deleteDupe ? 'GroupDupeDelete' : 'GroupFinalDelete'));
			actionCallback(command);
		}

		ConfirmDialog.showModal('DownloadsDeleteConfirmDialog', action, init, selCount);
	}

	this.updateContextWarning = function(menu, editIds)
	{
		var warning = $('.dropdown-warning', $(menu));
		Util.show(warning, editIds.length > 1);
		warning.text(I18n.translate('records_selected_warning', editIds.length));
	}

	this.update = function()
	{
		this.resetCategoryColumnWidth();
		var width = this.calcCategoryColumnWidth();
		$('#DownloadsTable_Category').css('width', width);
		$('#HistoryTable_Category').css('width', width);
	}
}(jQuery));

/*** DOWNLOADS ACTION MENU *************************************************************************/

var DownloadsActionsMenu = (new function($)
{
	'use strict'

	var $ActionsMenu;
	var curGroup;
	var beforeCallback;
	var completedCallback;
	var editIds;

	this.init = function()
	{
		$ActionsMenu = $('#DownloadsActionsMenu');
		$('#DownloadsActions_Pause').click(itemPause);
		$('#DownloadsActions_Resume').click(itemResume);
		$('#DownloadsActions_Delete').click(itemDelete);
		$('#DownloadsActions_CancelPP').click(itemCancelPP);
	}

	this.showPopupMenu = function(group, anchor, rect, before, completed)
	{
		curGroup = group;
		beforeCallback = before;
		completedCallback = completed;
		editIds = Downloads.buildContextIdList(group);

		// setup menu items
		Util.show('#DownloadsActions_CancelPP', group.postprocess);
		Util.show('#DownloadsActions_Delete', !group.postprocess);
		Util.show('#DownloadsActions_Pause', group.Kind === 'NZB' && !group.postprocess);
		Util.show('#DownloadsActions_Resume', false);
		DownloadsUI.updateContextWarning($ActionsMenu, editIds);

		if (!group.postprocess &&
			(group.RemainingSizeHi == group.PausedSizeHi &&
				group.RemainingSizeLo == group.PausedSizeLo &&
				group.Kind === 'NZB'))
		{
			$('#DownloadsActions_Resume').show();
			$('#DownloadsActions_Pause').hide();
		}

		DownloadsUI.buildDNZBLinks(group.Parameters, 'DownloadsActions_DNZB');
	
		Frontend.showPopupMenu($ActionsMenu, anchor, rect);
	}

	function itemPause(e)
	{
		e.preventDefault();
		beforeCallback('#Notif_Downloads_Paused');
		RPC.call('editqueue', ['GroupPause', '', editIds], completedCallback);
	}

	function itemResume(e)
	{
		e.preventDefault();
		beforeCallback('#Notif_Downloads_Resumed');
		RPC.call('editqueue', ['GroupResume', '', editIds], function()
		{
			if (Options.option('ParCheck') === 'force')
			{
				completedCallback();
			}
			else
			{
				RPC.call('editqueue', ['GroupPauseExtraPars', '', editIds], completedCallback);
			}
		});
	}

	function itemDelete(e)
	{
		e.preventDefault();
		DownloadsUI.deleteConfirm(doItemDelete, false, curGroup.Kind === 'NZB', curGroup.Kind === 'URL');
	}

	function doItemDelete(command)
	{
		beforeCallback('#Notif_Downloads_Deleted');
		RPC.call('editqueue', [command, '', editIds], completedCallback);
	}

	function itemCancelPP(e)
	{
		e.preventDefault();
		beforeCallback('#Notif_Downloads_PostCanceled');
		RPC.call('editqueue', ['PostDelete', '', editIds], completedCallback);
	}

}(jQuery));
