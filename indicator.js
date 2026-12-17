/* indicator.js
 * Copyright (C) 2025  Daniel K. O.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */


import GObject from 'gi://GObject';
import Secret from 'gi://Secret';
import St from 'gi://St';

import * as Main      from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import HOTP from './hotp.js';
import * as SecretUtils from './secretUtils.js';
import TOTP from './totp.js';
import YaOTP from './yaotp.js';

import {gettext as _} from 'resource:///org/gnome/shell/extensions/extension.js';


function copyToClipboard(text, show_code = true)
{
    // this runs inside gnome-shell, so we use St
    let clipboard = St.Clipboard.get_default();
    clipboard.set_text(St.ClipboardType.PRIMARY, text);
    clipboard.set_text(St.ClipboardType.CLIPBOARD, text);
    if (!show_code)
        text = '';
    Main.notify(_('OTP code copied to clipboard.'), text);
}


// The name from a Yandex export already carries the issuer as a prefix, and some
// entries have no issuer at all: don't repeat it and don't leave a dangling colon.
function joinLabel(issuer, name)
{
    if (!issuer)
        return name;
    if (!name)
        return issuer;
    if (name.toLowerCase().startsWith(issuer.toLowerCase() + ':'))
        return name;
    return `${issuer}: ${name}`;
}


function makeLabel({issuer, name})
{
    return joinLabel(issuer, name);
}


// A menu section that scrolls its items when they don't fit on the screen,
// instead of letting the menu grow past the bottom edge.
class ScrollableMenuSection extends PopupMenu.PopupMenuSection {

    #scroll;

    constructor()
    {
        super();

        this.#scroll = new St.ScrollView({
            hscrollbar_policy: St.PolicyType.NEVER,
            vscrollbar_policy: St.PolicyType.NEVER,
        });
        this.#scroll.add_child(this.box);
        this.#scroll._delegate = this;
        this.actor = this.#scroll;
    }

    // Must be called when the menu opens: cap the height to a fraction of the
    // work area, and only reserve space for a scrollbar when one is needed.
    updateMaxHeight(percent = 80)
    {
        let area = Main.layoutManager.getWorkAreaForMonitor(Main.layoutManager.primaryIndex);
        let max_height = Math.round(area.height * percent / 100);
        let [, height] = this.box.get_preferred_height(-1);
        this.#scroll.vscrollbar_policy =
            height > max_height ? St.PolicyType.AUTOMATIC : St.PolicyType.NEVER;
        this.#scroll.style = `max-height: ${max_height}px`;
    }

}


export default
class Indicator extends PanelMenu.Button {

    static {
        GObject.registerClass(this);
    }


    #ext;
    #lock_item;
    #otp_items = [];
    #otp_section;
    #unlock_item;


    constructor(ext)
    {
        super();

        this.#ext = ext;

        this.add_child(
            new St.Icon({
                icon_name: 'changes-prevent-symbolic',
                style_class: 'system-status-icon'
            })
        );

        this.#lock_item = this.menu.addAction(_('Lock OTP secrets'),
                                              this.lockOTPSecrets.bind(this),
                                              'changes-prevent-symbolic');

        this.#unlock_item = this.menu.addAction(_('Unlock OTP secrets...'),
                                                this.unlockOTPSecrets.bind(this),
                                                'changes-allow-symbolic');
        this.#unlock_item.visible = !this.#lock_item.visible;

        this.menu.addAction(_('Settings...'),
                            this.editOTPSecrets.bind(this),
                            'preferences-other-symbolic');

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem(_('OTP Secrets')));

        this.#otp_section = new ScrollableMenuSection();
        this.menu.addMenuItem(this.#otp_section);

        Main.panel.addToStatusArea(ext.uuid, this);
    }


    _init()
    {
        super._init(0.5, 'TOTP');
    }


    destroy()
    {
        this.#lock_item.destroy();
        this.#lock_item = null;

        this.#unlock_item.destroy();
        this.#unlock_item = null;

        this.clearOTPItems();
        super.destroy();
    }


    async _onOpenStateChanged(menu, is_open)
    {
        super._onOpenStateChanged(menu, is_open);

        try  {
            if (is_open) {
                let locked = await SecretUtils.isOTPCollectionLocked();
                this.#lock_item.visible = !locked;
                this.#unlock_item.visible = locked;
                if (locked)
                    this.clearOTPItems();
                else
                    await this.refreshOTPItems();
		const settings = this.#ext.getSettings();
                this.#otp_section.updateMaxHeight(settings.get_uint('menu-max-height'));
            } else
                this.clearOTPItems();
        }
        catch (e) {
            logError(e);
        }
    }


    async lockOTPSecrets()
    {
        try {
            if (!await SecretUtils.lockOTPCollection())
                // Sometimes the keyring locks just fine, yet it reports incorrectly that
                // nothing was locked. So we double check here.
                if (!await SecretUtils.isOTPCollectionLocked())
                    Main.notify(_('Failed to lock OTP secrets.'));
        }
        catch (e) {
            logError(e);
            Main.notifyError(_('Error locking OTP secrets.'), _(e.message));
        }
    }


    async unlockOTPSecrets()
    {
        try {
            if (!await SecretUtils.unlockOTPCollection())
                // Sometimes the keyring unlocks just fine, yet it reports incorrectly
                // that nothing was unlocked. So we double check here.
                if (await SecretUtils.isOTPCollectionLocked())
                    Main.notify(_('Failed to unlock OTP secrets.'));
        }
        catch (e) {
            logError(e);
            Main.notifyError(_('Error unlocking OTP secrets.'), _(e.message));
        }
    }


    editOTPSecrets()
    {
        this.#ext.openPreferences();
    }


    async refreshOTPItems()
    {
        try {
            let secrets = await SecretUtils.getOTPItems();
            this.clearOTPItems();
            secrets.forEach(x => {
                let otp = null;
                let args = x.get_attributes();
                if (args.type == 'TOTP')
                    otp = new TOTP(args);
                if (args.type == 'HOTP')
                    otp = new HOTP(args);
                if (args.type == 'YAOTP')
                    otp = new YaOTP(args);
                if (otp == null)
                    throw Error(`BUG: args.type is ${args.type}`);
                let label = makeLabel(otp);
                let item = this.#otp_section.addAction(label,
                                                       this.copyCode.bind(this, otp),
                                                       'edit-copy-symbolic');
                this.#otp_items.push(item);
            });
        }
        catch (e) {
            logError(e);
            Main.notifyError(_('Error retrieving OTP items.'), _(e.message));
        }
    }


    clearOTPItems()
    {
        this.#otp_items.forEach(x => x.destroy());
        this.#otp_items = [];
    }


    async copyCode(otp)
    {
        try {
            otp.set_secret_value(await SecretUtils.getSecret(otp));
            const code = otp.code();
            if (otp.type == 'HOTP')
                await SecretUtils.incrementHOTP(otp);
            const settings = this.#ext.getSettings();
            copyToClipboard(code, settings.get_boolean('show-code-notification'));
        }
        catch (e) {
            logError(e);
            Main.notifyError(_('Error copying the OTP authentication code.'), _(e.message));
        }
    }

};
