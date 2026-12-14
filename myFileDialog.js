/* myFileDialog.js
 * Copyright (C) 2026  Daniel K. O.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Implements most of Gtk.FileDialog the extension needs.

const Gio     = imports.gi.Gio;
const GLib    = imports.gi.GLib;
const GObject = imports.gi.GObject;
const Gtk     = imports.gi.Gtk;

const ExtensionUtils = imports.misc.extensionUtils;
const Me = ExtensionUtils.getCurrentExtension();

const _ = ExtensionUtils.gettext;

const DialogError = {
    CANCELLED: 1,
    DISMISSED: 2,
};


const DIALOG_ERROR_QUARK = 'my-file-dialog-error-quark';


var FileDialog =
class FileDialog extends Gtk.FileChooserDialog {

    static {
        GObject.registerClass(
            this
        );
    }


    #accept_label;
    #modal;

    #cancel_return = -1;
    #cancellable_signal = 0;
    #task;


    constructor({accept_label = _('_Open'),
                 default_filter = null,
                 filters = [],
                 initial_file = null,
                 initial_folder = null,
                 initial_name = null,
                 modal = true,
                 ...args})
    {
        args.action = Gtk.FileChooserAction.OPEN;
        super(args);

        this.#accept_label = accept_label;
        this.#modal = modal;

        this.add_button(_('_Cancel'), Gtk.ResponseType.CANCEL);
        this.add_button(accept_label, Gtk.ResponseType.ACCEPT);

        for (const filter of filters)
            this.add_filter(filter);

        if (default_filter)
            this.set_filter(default_filter);

        if (initial_folder)
            this.set_current_folder(initial_folder);
        if (initial_file)
            this.set_file(initial_file);
        if (initial_name)
            this.set_current_name(initial_name);

    }


    open(parent, cancellable, callback)
    {
        this.#task = Gio.Task.new(this, cancellable, callback);
        if (cancellable)
            this.#cancellable_signal = cancellable.connect('cancelled',
                                                           c => this._cancelled_cb(c));

        this.transient_for = parent;
        this.set_modal(this.#modal);
        this.present();
    }


    open_finish(result)
    {
        const [ok, value] = result.propagate_value();
        if (!ok)
            return null;
        return value;
    }


    _cancelled_cb(cancellable)
    {
        this.on_response(Gtk.ResponseType.CANCEL);
    }


    on_response(response)
    {
        const task = this.#task;
        this.#task = null;

        const cancellable = task?.get_cancellable();
        if (cancellable) {
            cancellable.disconnect(this.#cancellable_signal);
            this.#cancellable_signal = 0;
        }

        switch (response) {
            case Gtk.ResponseType.ACCEPT:
                task?.return_value(this.get_file());
                break;

            default:
                task?.return_error(
                    new GLib.Error(GLib.quark_from_string(DIALOG_ERROR_QUARK),
                                   DialogError.DISMISSED,
                                   'Dismissed')
                );
        }

        this.destroy();
    }


    on_close_request()
    {
        this.on_response(Gtk.ResponseType.DELETE_EVENT);
        return false;
    }

};
