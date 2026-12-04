/*
 *  user_space.c - A simple user space Thermal events notifier
 *
 *  Copyright (C) 2012 Intel Corp
 *  Copyright (C) 2012 Durgadoss R <durgadoss.r@intel.com>
 *
 *  ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; version 2 of the License.
 *
 *  This program is distributed in the hope that it will be useful, but
 *  WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, write to the Free Software Foundation, Inc.,
 *  59 Temple Place, Suite 330, Boston, MA 02111-1307 USA.
 *
 * ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 */

#include <linux/thermal.h>
#include <linux/slab.h>

#include "thermal_core.h"

/*
 * Where a zone is relative to a trip point. Below the trip temperature minus
 * the hysteresis the zone is clear, from the trip temperature up it is past
 * the trip, and in between it is in the hysteresis band. These are the edges
 * of the window that thermal_zone_set_trips() programs into the sensor.
 */
enum user_space_region {
	USER_SPACE_UNKNOWN,
	USER_SPACE_BELOW,
	USER_SPACE_BAND,
	USER_SPACE_ABOVE,
};

/*
 * What user space was last told about each trip point: the region the zone
 * was in, and the trip settings that applied at the time.
 */
struct user_space_trip {
	int temp;
	int hyst;
	enum user_space_region region;
};

static int user_space_bind(struct thermal_zone_device *tz)
{
	struct user_space_trip *trips;

	if (!tz->trips)
		return 0;

	trips = kcalloc(tz->trips, sizeof(*trips), GFP_KERNEL);
	if (!trips)
		return -ENOMEM;

	tz->governor_data = trips;
	return 0;
}

static void user_space_unbind(struct thermal_zone_device *tz)
{
	kfree(tz->governor_data);
	tz->governor_data = NULL;
}

/*
 * Return true if the zone moved to another region of @trip since user space
 * was last told about it, or if the trip settings changed since then. A
 * hysteresis written through sysfs only reprograms the sensor window and
 * does not update the zone, so the change is only seen on the next update,
 * which may already be the sensor reporting that the zone left the new
 * window. Reporting it then, whatever the region, keeps user space from
 * missing that.
 */
static bool user_space_trip_crossed(struct thermal_zone_device *tz, int trip)
{
	struct user_space_trip *state = tz->governor_data;
	enum user_space_region region;
	int trip_temp, hyst = 0;

	if (!state || trip >= tz->trips)
		return true;

	if (tz->temperature == THERMAL_TEMP_INVALID ||
	    tz->ops->get_trip_temp(tz, trip, &trip_temp))
		return false;

	if (tz->ops->get_trip_hyst)
		tz->ops->get_trip_hyst(tz, trip, &hyst);

	if (tz->temperature >= trip_temp)
		region = USER_SPACE_ABOVE;
	else if (tz->temperature > trip_temp - hyst)
		region = USER_SPACE_BAND;
	else
		region = USER_SPACE_BELOW;

	state += trip;
	if (state->temp != trip_temp || state->hyst != hyst) {
		state->temp = trip_temp;
		state->hyst = hyst;
		state->region = USER_SPACE_UNKNOWN;
	}

	if (region == state->region)
		return false;

	state->region = region;
	return true;
}

/**
 * notify_user_space - Notifies user space about thermal events
 * @tz - thermal_zone_device
 * @trip - trip point index
 *
 * This function notifies the user space through UEvents when the zone
 * crosses an edge of a trip point's window or the trip settings change.
 */
static int notify_user_space(struct thermal_zone_device *tz, int trip)
{
	char *thermal_prop[5];
	int i;

	mutex_lock(&tz->lock);
	if (!user_space_trip_crossed(tz, trip)) {
		mutex_unlock(&tz->lock);
		return 0;
	}
	thermal_prop[0] = kasprintf(GFP_KERNEL, "NAME=%s", tz->type);
	thermal_prop[1] = kasprintf(GFP_KERNEL, "TEMP=%d", tz->temperature);
	thermal_prop[2] = kasprintf(GFP_KERNEL, "TRIP=%d", trip);
	thermal_prop[3] = kasprintf(GFP_KERNEL, "EVENT=%d", tz->notify_event);
	thermal_prop[4] = NULL;
	kobject_uevent_env(&tz->device.kobj, KOBJ_CHANGE, thermal_prop);
	for (i = 0; i < 4; ++i)
		kfree(thermal_prop[i]);
	mutex_unlock(&tz->lock);
	return 0;
}

static struct thermal_governor thermal_gov_user_space = {
	.name		= "user_space",
	.bind_to_tz	= user_space_bind,
	.unbind_from_tz	= user_space_unbind,
	.throttle	= notify_user_space,
};

int thermal_gov_user_space_register(void)
{
	return thermal_register_governor(&thermal_gov_user_space);
}

void thermal_gov_user_space_unregister(void)
{
	thermal_unregister_governor(&thermal_gov_user_space);
}

