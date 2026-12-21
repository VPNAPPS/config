import copy
import unittest

from create_configs_json import build_config_json_from_proxies
from merge_configs import MAX_PROXIES_PER_CONFIG, individual_configs


class IndividualConfigsTest(unittest.TestCase):
    def test_uncapped_and_deduplicated_without_changing_legacy_input(self):
        count = MAX_PROXIES_PER_CONFIG + 1
        proxies = [
            {"tag": f"proxy{i}", "protocol": "socks", "settings": {"servers": [
                {"address": "example.org", "port": 1000 + i}
            ]}}
            for i in range(count)
        ]
        proxies.append(dict(proxies[0], tag="duplicate"))
        source = build_config_json_from_proxies("🇬🇧 United Kingdom", proxies)
        original = copy.deepcopy(source)

        singles = individual_configs([source])
        self.assertEqual(source, original)
        self.assertEqual(len(singles), count)
        for i, config in enumerate(singles, 1):
            self.assertEqual(config["remarks"], f"🇬🇧 United Kingdom {i}")
            self.assertNotIn("observatory", config)
            self.assertNotIn("balancers", config["routing"])
            self.assertEqual(config["outbounds"][0], dict(proxies[i - 1], tag="proxy"))
            self.assertEqual(config["outbounds"][1:], source["outbounds"][len(proxies):])
            self.assertEqual(config["routing"]["rules"][-1],
                             {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})

    def test_custom_tags_and_provider_labels(self):
        sources = [
            {
                "remarks": label,
                "outbounds": [{"tag": "axel-135", "protocol": protocol},
                              {"tag": "client-dns", "protocol": "dns"}],
                "routing": {"rules": [{"outboundTag": "client-dns"},
                                      {"outboundTag": "axel-135"}]},
            }
            for label, protocol in [
                ("🇳🇱 Netherlands #123 KD Fast ⚡️", "shadowsocks"),
                ("🇩🇪 Germany #456 LN Fast ⚡", "vless"),
            ]
        ]
        singles = individual_configs(sources)
        self.assertEqual([c["remarks"] for c in singles], ["🇳🇱 Netherlands 1", "🇩🇪 Germany 2"])
        self.assertEqual(singles[0]["routing"]["rules"],
                         [{"outboundTag": "client-dns"}, {"outboundTag": "proxy"}])


if __name__ == "__main__":
    unittest.main()
