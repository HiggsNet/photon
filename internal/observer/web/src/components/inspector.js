import { esc } from '../format.js';
import { navigate } from '../router.js';
import { emptyState, loading } from './card.js';

function groupBy(items, groupOf) {
    const groups = new Map();
    for (const item of items) {
        const name = groupOf(item);
        if (!groups.has(name)) groups.set(name, []);
        groups.get(name).push(item);
    }
    return groups;
}

export function directoryGroups(items, groupOf, renderGroup) {
    return Array.from(groupBy(items, groupOf), ([name, group]) => renderGroup(name, group)).join('');
}

export function directoryGroup(name, rows, secondary = '') {
    return `<section class="directory-group">
        <h3><span title="${esc(name)}">${esc(name)}</span>${secondary ? `<small title="${esc(secondary)}">${esc(secondary)}</small>` : ''}</h3>
        ${rows}
    </section>`;
}

export function zoneDirectory(items, zoneOf, renderRows) {
    return directoryGroups(items, item => {
        const zone = zoneOf(item);
        if (!zone) return '';
        const separator = zone.indexOf('.');
        return separator > 0 ? zone.slice(separator + 1) || '.' : '.';
    }, (zone, group) => directoryGroup(zone === '.' ? 'Root zone' : zone || 'Unknown zone', renderRows(group)));
}

export function linkPeerKey(link) {
    return link.peer_zone || link.id || link.health?.instance_id || '';
}

export function linkDirectory(links, renderRows) {
    return zoneDirectory(links, link => link.peer_zone, peers => directoryGroups(peers, linkPeerKey, (_key, items) => {
        const groups = groupBy(items, link => link.group_id || '');
        const rows = Array.from(groups, ([group, members]) => renderRows(members, groups.size > 1 ? group : '')).flat();
        const zone = items[0].peer_zone || '–';
        const labels = rows.some(row => row.label)
            ? rows.map(({label}) => `<small class="directory-name" title="${esc(label)}">${esc(label)}</small>`).join('')
            : '';
        return `<div class="directory-peer" style="--peer-rows:${rows.length}">
            <div class="directory-peer-zone"><span class="directory-name" title="${esc(zone)}">${esc(zoneLabel(zone))}</span>${labels}</div>
            <div class="directory-peer-rows">${rows.map(({cells}) => `<div class="directory-row">${cells}</div>`).join('')}</div>
        </div>`;
    }));
}

export function zoneLabel(zone) {
    return zone.split('.')[0] || zone;
}

export function directoryRow(key, label, selected, cells) {
    return `<button type="button" class="directory-row" data-directory-key="${esc(key)}"
        aria-pressed="${selected}" title="${esc(label)}">${cells}</button>`;
}

export function underlayLabel(link) {
    const path = link.path_key || link.desired?.path_key || '';
    const family = link.underlay_family || path.replace(/^family:/, '');
    if (family === 'ipv4') return 'IPv4';
    if (family === 'ipv6') return 'IPv6';
    return family && family !== 'default' ? family : link.interface_name || link.desired?.interface_name || 'Default';
}

export function linkFamilyRows(links) {
    const families = groupBy(links, underlayLabel);
    const ipv4 = families.get('IPv4') || [];
    const ipv6 = families.get('IPv6') || [];
    families.delete('IPv4');
    families.delete('IPv6');
    return [
        ...Array.from({ length: Math.max(ipv4.length, ipv6.length) }, (_, i) => [ipv4[i], ipv6[i]]),
        ...Array.from(families.values()).flat().map(link => [link]),
    ];
}

const listPositions = new WeakMap();

export function renderInspectorLoading(container, page, header) {
    if (container.querySelector('.inspector')?.dataset.page !== page) {
        container.innerHTML = header + loading();
    }
}

export function renderInspector(container, route, {header, columns, list, empty, detail, selection, openDetail}) {
    const old = container.querySelector('.inspector');
    const samePage = old?.dataset.page === route.page;
    const sameList = samePage && old.dataset.filter === route.filter;
    const oldList = old?.querySelector('.directory-scroll');
    const oldDetail = old?.querySelector('.inspector-detail');
    const oldSelection = old?.dataset.selection;
    const listPosition = !sameList ? 0 : oldList.getClientRects().length
        ? oldList.scrollTop
        : listPositions.get(container) || 0;
    const detailPosition = samePage && oldSelection === selection ? oldDetail.scrollTop : 0;
    const active = document.activeElement;
    const focusedKey = samePage && container.contains(active) ? active.dataset.directoryKey : undefined;
    const returningToList = old?.querySelector('.inspector-back') === active;

    const directoryContent = list || emptyState(empty);
    const detailContent = `<button type="button" class="btn inspector-back">← Back to list</button>${detail}`;
    if (samePage) {
        container.querySelector('.page-header').outerHTML = header;
        old.classList.toggle('inspector-selected', openDetail);
        old.dataset.filter = route.filter;
        old.dataset.selection = selection;
        oldList.innerHTML = directoryContent;
        oldDetail.innerHTML = detailContent;
    } else {
        container.innerHTML = `${header}
        <div class="inspector inspector-${esc(route.page)}${openDetail ? ' inspector-selected' : ''}"
            data-page="${esc(route.page)}" data-filter="${esc(route.filter)}" data-selection="${esc(selection)}">
            <section class="directory" aria-label="${esc(columns[0])} list">
                <div class="directory-columns" aria-hidden="true">${columns.map(column => `<span>${esc(column)}</span>`).join('')}</div>
                <div class="directory-scroll" tabindex="0">${directoryContent}</div>
            </section>
            <section class="inspector-detail" aria-label="Details" tabindex="0">
                ${detailContent}
            </section>
        </div>`;
    }

    container.querySelector('#page-filter').addEventListener('input', ev => {
        navigate(route.page, route.selected, ev.target.value);
    });
    const listPane = container.querySelector('.directory-scroll');
    const detailPane = container.querySelector('.inspector-detail');
    const back = detailPane.querySelector('.inspector-back');
    back.addEventListener('click', () => navigate(route.page, '', route.filter));
    const buttons = Array.from(container.querySelectorAll('[data-directory-key]'));
    buttons.forEach(button => {
        button.addEventListener('click', () => navigate(route.page, button.dataset.directoryKey, route.filter));
    });
    listPositions.set(container, listPosition);
    listPane.scrollTop = listPosition;
    detailPane.scrollTop = detailPosition;
    listPane.onscroll = () => {
        if (listPane.getClientRects().length) listPositions.set(container, listPane.scrollTop);
    };

    if (!sameList && route.selected && listPane.getClientRects().length) {
        listPane.querySelector('[aria-pressed="true"]')?.scrollIntoView({block: 'nearest'});
    }
    if (sameList && (focusedKey !== undefined || returningToList)) {
        if (!listPane.getClientRects().length) {
            back.focus({preventScroll: true});
        } else {
            const button = buttons.find(button => button.dataset.directoryKey === (focusedKey ?? oldSelection));
            (button || listPane).focus({preventScroll: true});
        }
    }
}
