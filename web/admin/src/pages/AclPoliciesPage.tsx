import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Checkbox,
  DismissibleTag,
  InlineLoading,
  InlineNotification,
  Modal,
  Search,
  Tab,
  TabList,
  TabPanel,
  TabPanels,
  Tabs,
  Tag,
  TextArea,
  TextInput,
} from '@carbon/react';
import {
  Add,
  ArrowDown,
  ArrowUp,
  Close,
  Edit,
  Globe,
  List,
  Network_3,
  Renew,
  Security,
  TrashCan,
  Url,
} from '@carbon/icons-react';
import {
  CountryBadge,
  PageHeader,
  SaveActionBar,
  SectionCard,
  StatusToggle,
} from '../components/common';
import { COUNTRIES_MAP } from '../data/geoData';
import { apiService } from '../services/api';
import type { AclCriteria, AclException, AclExceptionSet, AclPoliciesConfig, AclPolicy } from '../types';
import {
  createRuleId,
  isValidHostPattern,
  isValidIpOrCidr,
  isValidUrlPattern,
} from '../utils/validators';

interface CriteriaDraft {
  countries: string[];
  urls: string[];
  ips: string[];
}

type ExceptionTarget = 'countries' | 'urls' | 'ips';

type ExceptionDraft = CriteriaDraft;

interface PolicyDraft {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  hosts: string[];
  block: CriteriaDraft;
  exceptions: {
    countries: ExceptionDraft[];
    urls: ExceptionDraft[];
    ips: ExceptionDraft[];
  };
}

interface NotificationState {
  kind: 'success' | 'error' | 'info' | 'warning';
  title: string;
  subtitle?: string;
}

const emptyCriteria = (): CriteriaDraft => ({ countries: [], urls: [], ips: [] });

const emptyExceptionDraft = (): ExceptionDraft => emptyCriteria();

const emptyExceptionSetDraft = (): PolicyDraft['exceptions'] => ({
  countries: [],
  urls: [],
  ips: [],
});

const emptyPolicyDraft = (): PolicyDraft => ({
  id: createRuleId(),
  name: '',
  description: '',
  enabled: true,
  hosts: [],
  block: emptyCriteria(),
  exceptions: emptyExceptionSetDraft(),
});

const exceptionToDraft = (exception: AclException): ExceptionDraft => ({
  countries: [...(exception.countries || [])],
  urls: [...(exception.urls || [])],
  ips: [...(exception.ips || [])],
});

const draftFromPolicy = (policy: AclPolicy): PolicyDraft => ({
  id: policy.id,
  name: policy.name || '',
  description: policy.description || '',
  enabled: policy.enabled !== false,
  hosts: [...(policy.hosts || [])],
  block: {
    countries: [...(policy.block?.countries || [])],
    urls: [...(policy.block?.urls || [])],
    ips: [...(policy.block?.ips || [])],
  },
  exceptions: {
    countries: (policy.exceptions?.countries || []).map(exceptionToDraft),
    urls: (policy.exceptions?.urls || []).map(exceptionToDraft),
    ips: (policy.exceptions?.ips || []).map(exceptionToDraft),
  },
});

const compactCriteria = (criteria: CriteriaDraft): AclCriteria => {
  const result: AclCriteria = {};

  const countries = Array.from(
    new Set(
      criteria.countries
        .map((code) => code.trim().toUpperCase())
        .filter((code) => /^[A-Z]{2}$/.test(code))
    )
  ).sort();
  if (countries.length > 0) result.countries = countries;

  const urls = criteria.urls.map((url) => url.trim()).filter(Boolean);
  if (urls.length > 0) result.urls = urls;

  const ips = Array.from(new Set(criteria.ips.map((ip) => ip.trim()).filter(Boolean)));
  if (ips.length > 0) result.ips = ips;

  return result;
};

const compactException = (entry: ExceptionDraft): AclException | null => {
  const criteria = compactCriteria(entry);
  return Object.keys(criteria).length > 0 ? criteria : null;
};

const compactExceptionList = (entries: ExceptionDraft[]): AclException[] => {
  const seen = new Set<string>();
  const result: AclException[] = [];
  for (const entry of entries) {
    const compacted = compactException(entry);
    if (!compacted) continue;
    const key = JSON.stringify(compacted);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(compacted);
  }
  return result;
};

const policyFromDraft = (draft: PolicyDraft): AclPolicy => {
  const name = draft.name.trim();
  const description = draft.description.trim();
  const hosts = Array.from(new Set(draft.hosts.map((host) => host.trim()).filter(Boolean)));

  const exceptions: AclExceptionSet = {};
  for (const target of ['countries', 'urls', 'ips'] as const) {
    const entries = compactExceptionList(draft.exceptions[target]);
    if (entries.length > 0) exceptions[target] = entries;
  }

  return {
    id: draft.id || createRuleId(),
    enabled: draft.enabled,
    hosts,
    block: compactCriteria(draft.block),
    ...(name ? { name } : {}),
    ...(description ? { description } : {}),
    ...(Object.keys(exceptions).length > 0 ? { exceptions } : {}),
  };
};

const filterCountryEntries = (query: string): Array<[string, string]> => {
  const normalized = query.trim().toLowerCase();
  return Object.entries(COUNTRIES_MAP).filter(([code, name]) => {
    if (!normalized) return true;
    return code.toLowerCase().includes(normalized) || name.toLowerCase().includes(normalized);
  });
};

const fieldLabelStyle: React.CSSProperties = {
  fontSize: '12px',
  fontWeight: 600,
  color: 'var(--cds-text-primary)',
  marginBottom: '6px',
};

const helperStyle: React.CSSProperties = {
  fontSize: '11px',
  color: 'var(--cds-text-helper)',
  lineHeight: 1.4,
  marginTop: '4px',
};

const chipRowStyle: React.CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: '4px',
  marginTop: '6px',
};

const inputRowStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'flex-end',
  gap: '8px',
  flexWrap: 'wrap',
};

const inputGrowStyle: React.CSSProperties = {
  flex: '1 1 260px',
  minWidth: 0,
};

const exceptionSectionStyle: React.CSSProperties = {
  marginTop: '16px',
  paddingTop: '12px',
  borderTop: '1px solid var(--cds-border-subtle)',
};

const exceptionCardStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'flex-start',
  gap: '8px',
  padding: '10px',
  background: 'var(--cds-layer-02)',
  border: '1px solid var(--cds-border-subtle)',
};

const exceptionGroupStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: '8px',
  flexWrap: 'wrap',
};

const exceptionGroupLabelStyle: React.CSSProperties = {
  fontSize: '11px',
  fontWeight: 600,
  color: 'var(--cds-text-secondary)',
  minWidth: '64px',
};

const hostListStyle: React.CSSProperties = {
  marginTop: '8px',
  maxHeight: '220px',
  overflowY: 'auto',
  border: '1px solid var(--cds-border-subtle)',
  padding: '8px',
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))',
  gap: '4px',
};

const countryGridStyle: React.CSSProperties = {
  maxHeight: '320px',
  overflowY: 'auto',
  border: '1px solid var(--cds-border-subtle)',
  padding: '8px',
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
  gap: '4px',
};

const CountryChip: React.FC<{ code: string; onRemove: () => void }> = ({ code, onRemove }) => (
  <span
    style={{
      display: 'inline-flex',
      alignItems: 'center',
      gap: '4px',
      padding: '1px 4px',
      background: 'var(--cds-layer-02)',
      border: '1px solid var(--cds-border-subtle)',
    }}
  >
    <CountryBadge code={code} />
    <button
      type="button"
      aria-label={`Remove ${code}`}
      onClick={onRemove}
      style={{
        background: 'none',
        border: 'none',
        padding: 0,
        cursor: 'pointer',
        display: 'inline-flex',
        color: 'var(--cds-icon-secondary)',
      }}
    >
      <Close size={12} />
    </button>
  </span>
);

export const AclPoliciesPage: React.FC = () => {
  const [enabled, setEnabled] = useState<boolean>(false);
  const [policies, setPolicies] = useState<AclPolicy[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [isDirty, setIsDirty] = useState<boolean>(false);
  const [notification, setNotification] = useState<NotificationState | null>(null);

  const [availableHosts, setAvailableHosts] = useState<string[]>([]);
  const [routesLoading, setRoutesLoading] = useState<boolean>(true);
  const [routesError, setRoutesError] = useState<string | null>(null);

  const [isPolicyModalOpen, setIsPolicyModalOpen] = useState<boolean>(false);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [draft, setDraft] = useState<PolicyDraft>(() => emptyPolicyDraft());
  const [activeTab, setActiveTab] = useState<number>(0);
  const [hostSearch, setHostSearch] = useState<string>('');
  const [manualHostInput, setManualHostInput] = useState<string>('');
  const [manualHostError, setManualHostError] = useState<string>('');
  const [deleteIndex, setDeleteIndex] = useState<number | null>(null);

  const [blockUrlInput, setBlockUrlInput] = useState<string>('');
  const [blockUrlError, setBlockUrlError] = useState<string>('');
  const [blockIpInput, setBlockIpInput] = useState<string>('');
  const [blockIpError, setBlockIpError] = useState<string>('');

  const [isCountryDialogOpen, setIsCountryDialogOpen] = useState<boolean>(false);
  const [countrySearch, setCountrySearch] = useState<string>('');
  const [countrySelection, setCountrySelection] = useState<string[]>([]);

  const [exceptionDialog, setExceptionDialog] = useState<{
    target: ExceptionTarget;
    index: number | null;
  } | null>(null);
  const [exceptionForm, setExceptionForm] = useState<ExceptionDraft>(() => emptyExceptionDraft());
  const [exceptionCountrySearch, setExceptionCountrySearch] = useState<string>('');
  const [exceptionUrlInput, setExceptionUrlInput] = useState<string>('');
  const [exceptionUrlError, setExceptionUrlError] = useState<string>('');
  const [exceptionIpInput, setExceptionIpInput] = useState<string>('');
  const [exceptionIpError, setExceptionIpError] = useState<string>('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const cfg = await apiService.getAclPoliciesConfig();
      if (!cfg) {
        setLoadError('The ACL policy configuration could not be loaded.');
        setPolicies([]);
        setEnabled(false);
      } else {
        setEnabled(Boolean(cfg.enabled));
        setPolicies(cfg.policies || []);
      }
      setIsDirty(false);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unexpected error while loading ACL policies.');
      setPolicies([]);
      setEnabled(false);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRoutes = useCallback(async () => {
    setRoutesLoading(true);
    setRoutesError(null);
    try {
      const routes = await apiService.getRoutes();
      const uniqueHosts = new Set<string>();
      routes.forEach((route) => {
        const hosts = route.hosts?.length ? route.hosts : route.match?.hosts || [];
        hosts.forEach((host) => {
          const value = String(host || '').trim();
          if (value && value !== '*') uniqueHosts.add(value);
        });
      });
      setAvailableHosts(Array.from(uniqueHosts).sort((a, b) => a.localeCompare(b)));
    } catch (err) {
      setRoutesError(err instanceof Error ? err.message : 'Unable to load routes for host selection.');
      setAvailableHosts([]);
    } finally {
      setRoutesLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
    void loadRoutes();
  }, [loadData, loadRoutes]);

  const filteredHosts = useMemo(() => {
    const query = hostSearch.trim().toLowerCase();
    if (!query) return availableHosts;
    return availableHosts.filter((host) => host.toLowerCase().includes(query));
  }, [availableHosts, hostSearch]);

  const filteredCountries = useMemo(() => filterCountryEntries(countrySearch), [countrySearch]);

  const filteredExceptionCountries = useMemo(
    () => filterCountryEntries(exceptionCountrySearch),
    [exceptionCountrySearch]
  );

  const selectedRouteHostCount = useMemo(
    () => draft.hosts.filter((host) => availableHosts.includes(host)).length,
    [availableHosts, draft.hosts]
  );

  const draftHasBlockCriteria =
    draft.block.countries.length + draft.block.urls.length + draft.block.ips.length > 0;
  const canSavePolicy = draft.hosts.length > 0;
  // Carbon modals keep their focus-wrap active while open, so a modal stacked on
  // top of this one cannot keep keyboard focus. Hide the policy modal while a
  // child dialog (country picker or exception editor) is open; its draft state
  // lives in this component and is preserved when it becomes visible again.
  const policyModalOpen = isPolicyModalOpen && !isCountryDialogOpen && exceptionDialog === null;

  const resetExceptionDialog = () => {
    setExceptionDialog(null);
    setExceptionForm(emptyExceptionDraft());
    setExceptionCountrySearch('');
    setExceptionUrlInput('');
    setExceptionUrlError('');
    setExceptionIpInput('');
    setExceptionIpError('');
  };

  const resetModalInputs = () => {
    setHostSearch('');
    setManualHostInput('');
    setManualHostError('');
    setBlockUrlInput('');
    setBlockUrlError('');
    setBlockIpInput('');
    setBlockIpError('');
    setIsCountryDialogOpen(false);
    setCountrySearch('');
    setCountrySelection([]);
    resetExceptionDialog();
  };

  const openAddPolicy = () => {
    if (loading || loadError) return;
    setEditingIndex(null);
    setDraft(emptyPolicyDraft());
    setActiveTab(0);
    resetModalInputs();
    setIsPolicyModalOpen(true);
  };

  const openEditPolicy = (index: number) => {
    const policy = policies[index];
    if (!policy) return;
    setEditingIndex(index);
    setDraft(draftFromPolicy(policy));
    setActiveTab(0);
    resetModalInputs();
    setIsPolicyModalOpen(true);
  };

  const closePolicyModal = () => {
    setIsPolicyModalOpen(false);
    setEditingIndex(null);
    setIsCountryDialogOpen(false);
    resetExceptionDialog();
  };

  const handleSavePolicy = () => {
    if (!canSavePolicy) return;
    const normalized = policyFromDraft(draft);

    setPolicies((prev) => {
      if (editingIndex === null || editingIndex < 0 || editingIndex >= prev.length) {
        return [...prev, normalized];
      }
      const next = [...prev];
      next[editingIndex] = normalized;
      return next;
    });
    setIsDirty(true);
    closePolicyModal();
  };

  const handleConfirmDelete = () => {
    if (deleteIndex === null) return;
    setPolicies((prev) => prev.filter((_, index) => index !== deleteIndex));
    setIsDirty(true);
    setDeleteIndex(null);
  };

  const movePolicy = (index: number, delta: number) => {
    setPolicies((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      const current = next[index];
      next[index] = next[target];
      next[target] = current;
      return next;
    });
    setIsDirty(true);
  };

  const togglePolicy = (index: number, checked: boolean) => {
    setPolicies((prev) =>
      prev.map((policy, policyIndex) =>
        policyIndex === index ? { ...policy, enabled: checked } : policy
      )
    );
    setIsDirty(true);
  };

  const addBlockUrl = () => {
    const value = blockUrlInput.trim();
    if (!value) return;
    if (!isValidUrlPattern(value)) {
      setBlockUrlError('Enter a valid URL glob starting with "/" (max 512 characters, balanced [ ]).');
      return;
    }
    setDraft((prev) => ({
      ...prev,
      block: {
        ...prev.block,
        urls: prev.block.urls.includes(value) ? prev.block.urls : [...prev.block.urls, value],
      },
    }));
    setBlockUrlInput('');
    setBlockUrlError('');
  };

  const removeBlockUrl = (value: string) => {
    setDraft((prev) => ({
      ...prev,
      block: { ...prev.block, urls: prev.block.urls.filter((url) => url !== value) },
    }));
  };

  const addBlockIp = () => {
    const value = blockIpInput.trim();
    if (!value) return;
    if (!isValidIpOrCidr(value)) {
      setBlockIpError('Enter a valid IPv4/IPv6 address or CIDR range.');
      return;
    }
    setDraft((prev) => ({
      ...prev,
      block: {
        ...prev.block,
        ips: prev.block.ips.includes(value) ? prev.block.ips : [...prev.block.ips, value],
      },
    }));
    setBlockIpInput('');
    setBlockIpError('');
  };

  const removeBlockIp = (value: string) => {
    setDraft((prev) => ({
      ...prev,
      block: { ...prev.block, ips: prev.block.ips.filter((ip) => ip !== value) },
    }));
  };

  const openCountryDialog = () => {
    setCountrySelection([...draft.block.countries]);
    setCountrySearch('');
    setIsCountryDialogOpen(true);
  };

  const closeCountryDialog = () => {
    setIsCountryDialogOpen(false);
    setCountrySearch('');
    setCountrySelection([]);
  };

  const toggleCountrySelection = (code: string) => {
    setCountrySelection((prev) =>
      prev.includes(code) ? prev.filter((country) => country !== code) : [...prev, code].sort()
    );
  };

  const commitCountryDialog = () => {
    setDraft((prev) => ({
      ...prev,
      block: { ...prev.block, countries: [...countrySelection].sort() },
    }));
    closeCountryDialog();
  };

  const openExceptionDialog = (target: ExceptionTarget, index: number | null = null) => {
    const existing = index !== null ? draft.exceptions[target][index] : undefined;
    setExceptionForm(existing ? exceptionToDraft(existing) : emptyExceptionDraft());
    setExceptionCountrySearch('');
    setExceptionUrlInput('');
    setExceptionUrlError('');
    setExceptionIpInput('');
    setExceptionIpError('');
    setExceptionDialog({ target, index });
  };

  const toggleExceptionCountry = (code: string) => {
    setExceptionForm((prev) => ({
      ...prev,
      countries: prev.countries.includes(code)
        ? prev.countries.filter((country) => country !== code)
        : [...prev.countries, code].sort(),
    }));
  };

  const addExceptionUrl = () => {
    const value = exceptionUrlInput.trim();
    if (!value) return;
    if (!isValidUrlPattern(value)) {
      setExceptionUrlError('Enter a valid URL glob starting with "/" (max 512 characters, balanced [ ]).');
      return;
    }
    setExceptionForm((prev) => ({
      ...prev,
      urls: prev.urls.includes(value) ? prev.urls : [...prev.urls, value],
    }));
    setExceptionUrlInput('');
    setExceptionUrlError('');
  };

  const removeExceptionUrl = (value: string) => {
    setExceptionForm((prev) => ({ ...prev, urls: prev.urls.filter((url) => url !== value) }));
  };

  const addExceptionIp = () => {
    const value = exceptionIpInput.trim();
    if (!value) return;
    if (!isValidIpOrCidr(value)) {
      setExceptionIpError('Enter a valid IPv4/IPv6 address or CIDR range.');
      return;
    }
    setExceptionForm((prev) => ({
      ...prev,
      ips: prev.ips.includes(value) ? prev.ips : [...prev.ips, value],
    }));
    setExceptionIpInput('');
    setExceptionIpError('');
  };

  const removeExceptionIp = (value: string) => {
    setExceptionForm((prev) => ({ ...prev, ips: prev.ips.filter((ip) => ip !== value) }));
  };

  const exceptionFormHasConditions =
    exceptionForm.countries.length + exceptionForm.urls.length + exceptionForm.ips.length > 0;

  const commitExceptionDialog = () => {
    if (!exceptionDialog || !exceptionFormHasConditions) return;
    const { target, index } = exceptionDialog;
    setDraft((prev) => {
      const list = [...prev.exceptions[target]];
      const entry = exceptionToDraft(exceptionForm);
      if (index === null || index < 0 || index >= list.length) {
        list.push(entry);
      } else {
        list[index] = entry;
      }
      return { ...prev, exceptions: { ...prev.exceptions, [target]: list } };
    });
    resetExceptionDialog();
  };

  const removeException = (target: ExceptionTarget, index: number) => {
    setDraft((prev) => ({
      ...prev,
      exceptions: {
        ...prev.exceptions,
        [target]: prev.exceptions[target].filter((_, entryIndex) => entryIndex !== index),
      },
    }));
  };

  const toggleHost = (host: string, checked: boolean) => {
    setDraft((prev) => ({
      ...prev,
      hosts: checked
        ? prev.hosts.includes(host)
          ? prev.hosts
          : [...prev.hosts, host]
        : prev.hosts.filter((entry) => entry !== host),
    }));
  };

  const addManualHost = () => {
    const value = manualHostInput.trim();
    if (!value) return;
    if (!isValidHostPattern(value)) {
      setManualHostError('Enter a host such as api.example.com, *.example.com, or *.');
      return;
    }
    setDraft((prev) => ({
      ...prev,
      hosts: prev.hosts.includes(value) ? prev.hosts : [...prev.hosts, value],
    }));
    setManualHostInput('');
    setManualHostError('');
  };

  const removeHost = (host: string) => {
    setDraft((prev) => ({ ...prev, hosts: prev.hosts.filter((entry) => entry !== host) }));
  };

  const handleSave = async () => {
    setIsSaving(true);
    setNotification(null);
    try {
      const payload: AclPoliciesConfig = { enabled, policies };
      const ok = await apiService.saveAclPoliciesConfig(payload);
      if (ok) {
        setIsDirty(false);
        setNotification({ kind: 'success', title: 'ACL policies saved.' });
      } else {
        setNotification({
          kind: 'error',
          title: 'Failed to save ACL policies.',
          subtitle: 'The server rejected the request. Review the configuration and try again.',
        });
      }
    } catch (err) {
      setNotification({
        kind: 'error',
        title: 'Failed to save ACL policies.',
        subtitle: err instanceof Error ? err.message : 'Unexpected error.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleReset = () => {
    setNotification(null);
    void loadData();
  };

  const renderPolicyRow = (policy: AclPolicy, index: number) => {
    const countryCount = policy.block?.countries?.length || 0;
    const urlCount = policy.block?.urls?.length || 0;
    const ipCount = policy.block?.ips?.length || 0;
    const isNoOp = countryCount + urlCount + ipCount === 0;
    const hostSummary =
      policy.hosts.length === 0
        ? 'No hosts'
        : `${policy.hosts.slice(0, 2).join(', ')}${
            policy.hosts.length > 2 ? ` +${policy.hosts.length - 2}` : ''
          }`;

    return (
      <div
        key={policy.id}
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          gap: '12px',
          padding: '14px 0',
          borderBottom: index === policies.length - 1 ? 'none' : '1px solid var(--cds-border-subtle)',
        }}
      >
        <span
          style={{
            width: '24px',
            height: '24px',
            borderRadius: '50%',
            background: 'var(--cds-layer-02)',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: '11px',
            fontWeight: 600,
            color: 'var(--cds-text-secondary)',
            flexShrink: 0,
          }}
        >
          {index + 1}
        </span>

        <StatusToggle
          id={`acl-policy-enabled-${policy.id}`}
          toggled={policy.enabled !== false}
          onToggle={(checked) => togglePolicy(index, checked)}
          size="sm"
          hideLabel
          ariaLabel={`Enable ${policy.name || `policy ${index + 1}`}`}
        />

        <div style={{ minWidth: 0, flex: '1 1 260px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span style={{ fontWeight: 600, color: 'var(--cds-text-primary)', fontSize: '14px' }}>
              {policy.name || `ACL ${index + 1}`}
            </span>
            {policy.enabled === false && (
              <Tag type="outline" size="sm">
                Disabled
              </Tag>
            )}
            {isNoOp && (
              <Tag type="outline" size="sm">
                No-op
              </Tag>
            )}
          </div>
          {policy.description && (
            <div style={{ fontSize: '12px', color: 'var(--cds-text-secondary)', marginTop: '2px' }}>
              {policy.description}
            </div>
          )}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', marginTop: '6px' }}>
            {isNoOp ? (
              <Tag type="outline" size="sm">
                No block criteria
              </Tag>
            ) : (
              <>
                {countryCount > 0 && (
                  <Tag type="red" size="sm">
                    {countryCount} {countryCount === 1 ? 'country' : 'countries'}
                  </Tag>
                )}
                {urlCount > 0 && (
                  <Tag type="magenta" size="sm">
                    {urlCount} {urlCount === 1 ? 'URL' : 'URLs'}
                  </Tag>
                )}
                {ipCount > 0 && (
                  <Tag type="purple" size="sm">
                    {ipCount} {ipCount === 1 ? 'IP' : 'IPs'}
                  </Tag>
                )}
              </>
            )}
          </div>
        </div>

        <div style={{ flex: '0 1 200px' }}>
          <div style={fieldLabelStyle}>Applied hosts</div>
          <div style={chipRowStyle}>
            <Tag type="blue" size="sm">
              {hostSummary}
            </Tag>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '2px', marginLeft: 'auto' }}>
          <Button
            kind="ghost"
            size="sm"
            hasIconOnly
            renderIcon={ArrowUp}
            iconDescription="Move policy up"
            disabled={index === 0}
            onClick={() => movePolicy(index, -1)}
          />
          <Button
            kind="ghost"
            size="sm"
            hasIconOnly
            renderIcon={ArrowDown}
            iconDescription="Move policy down"
            disabled={index === policies.length - 1}
            onClick={() => movePolicy(index, 1)}
          />
          <Button
            kind="ghost"
            size="sm"
            hasIconOnly
            renderIcon={Edit}
            iconDescription="Edit policy"
            onClick={() => openEditPolicy(index)}
          />
          <Button
            kind="danger--ghost"
            size="sm"
            hasIconOnly
            renderIcon={TrashCan}
            iconDescription="Delete policy"
            onClick={() => setDeleteIndex(index)}
          />
        </div>
      </div>
    );
  };

  const renderPoliciesBody = () => {
    if (loading) {
      return (
        <div style={{ padding: '32px', display: 'flex', justifyContent: 'center' }}>
          <InlineLoading description="Loading ACL policies..." />
        </div>
      );
    }

    if (loadError) {
      return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <InlineNotification
            kind="error"
            hideCloseButton
            title="Unable to load ACL policies"
            subtitle={loadError}
          />
          <div>
            <Button kind="tertiary" size="sm" renderIcon={Renew} onClick={() => void loadData()}>
              Retry
            </Button>
          </div>
        </div>
      );
    }

    if (policies.length === 0) {
      return (
        <div
          style={{
            padding: '48px 16px',
            textAlign: 'center',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: '8px',
            color: 'var(--cds-text-secondary)',
          }}
        >
          <List size={32} style={{ color: 'var(--cds-icon-secondary)' }} />
          <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--cds-text-primary)' }}>
            No ACL policies
          </div>
          <div style={{ fontSize: '13px' }}>
            Add a policy to block traffic by country, URL, or IP for selected hosts.
          </div>
          <Button kind="tertiary" size="sm" renderIcon={Add} onClick={openAddPolicy}>
            Add first ACL
          </Button>
        </div>
      );
    }

    return <div>{policies.map((policy, index) => renderPolicyRow(policy, index))}</div>;
  };

  const exceptionTargetLabel = (target: ExceptionTarget): string =>
    target === 'countries' ? 'country' : target === 'urls' ? 'URL' : 'IP';

  const renderExceptionCard = (target: ExceptionTarget, entry: ExceptionDraft, index: number) => {
    const hasConditions = entry.countries.length + entry.urls.length + entry.ips.length > 0;
    return (
      <div key={`${target}-exception-${index}`} style={exceptionCardStyle}>
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '6px',
            minWidth: 0,
            flex: '1 1 260px',
          }}
        >
          {!hasConditions && <Tag type="outline" size="sm">No conditions</Tag>}
          {entry.countries.length > 0 && (
            <div style={exceptionGroupStyle}>
              <span style={exceptionGroupLabelStyle}>Countries</span>
              <div style={{ ...chipRowStyle, marginTop: 0 }}>
                {entry.countries.map((code) => (
                  <CountryBadge key={code} code={code} />
                ))}
              </div>
            </div>
          )}
          {entry.urls.length > 0 && (
            <div style={exceptionGroupStyle}>
              <span style={exceptionGroupLabelStyle}>URLs</span>
              <div style={{ ...chipRowStyle, marginTop: 0 }}>
                {entry.urls.map((url) => (
                  <Tag key={url} type="magenta" size="sm">
                    {url}
                  </Tag>
                ))}
              </div>
            </div>
          )}
          {entry.ips.length > 0 && (
            <div style={exceptionGroupStyle}>
              <span style={exceptionGroupLabelStyle}>IPs</span>
              <div style={{ ...chipRowStyle, marginTop: 0 }}>
                {entry.ips.map((ip) => (
                  <Tag key={ip} type="purple" size="sm">
                    {ip}
                  </Tag>
                ))}
              </div>
            </div>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '2px' }}>
          <Button
            kind="ghost"
            size="sm"
            hasIconOnly
            renderIcon={Edit}
            iconDescription="Edit exception"
            onClick={() => openExceptionDialog(target, index)}
          />
          <Button
            kind="danger--ghost"
            size="sm"
            hasIconOnly
            renderIcon={TrashCan}
            iconDescription="Delete exception"
            onClick={() => removeException(target, index)}
          />
        </div>
      </div>
    );
  };

  const renderExceptionList = (target: ExceptionTarget) => {
    const entries = draft.exceptions[target];
    return (
      <div style={exceptionSectionStyle}>
        <div
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: '8px',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ minWidth: 0 }}>
            <div style={fieldLabelStyle}>Exceptions</div>
            <div style={helperStyle}>
              An exception matches when any of its conditions matches. Exceptions only apply to the
              block criterion they belong to.
            </div>
          </div>
          <Button
            kind="ghost"
            size="sm"
            renderIcon={Add}
            onClick={() => openExceptionDialog(target)}
          >
            Add Exception
          </Button>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '10px' }}>
          {entries.length === 0 ? (
            <Tag type="outline" size="sm">No exceptions</Tag>
          ) : (
            entries.map((entry, index) => renderExceptionCard(target, entry, index))
          )}
        </div>
      </div>
    );
  };

  return (
    <div style={{ padding: '32px 32px 80px', width: '100%', boxSizing: 'border-box' }}>
      <PageHeader
        kicker="Traffic control"
        title="ACL Policies"
        icon={Security}
        subtitle="Block traffic by country, URL, or IP per host, with composite exceptions for each block criterion."
        action={
          <Button
            kind="primary"
            renderIcon={Add}
            onClick={openAddPolicy}
            disabled={loading || Boolean(loadError)}
          >
            Add ACL
          </Button>
        }
      />

      {notification && (
        <div style={{ marginBottom: '20px' }}>
          <InlineNotification
            kind={notification.kind}
            title={notification.title}
            subtitle={notification.subtitle}
            onClose={() => setNotification(null)}
            onCloseButtonClick={() => setNotification(null)}
          />
        </div>
      )}

      <SectionCard
        title="Policy status"
        icon={Security}
        description="When enabled, matching requests are blocked at the edge. Policies are evaluated in list order and the first matching block wins."
      >
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '16px' }}>
          <StatusToggle
            id="acl-global-enabled"
            toggled={enabled}
            onToggle={(checked) => {
              setEnabled(checked);
              setIsDirty(true);
            }}
            label="Enable ACL blocking"
            size="md"
            disabled={loading || Boolean(loadError)}
            description={
              enabled
                ? 'Matching requests are blocked.'
                : 'Policies are staged and will not block traffic until ACL blocking is enabled and saved.'
            }
          />
          <div style={{ display: 'flex', gap: '6px', marginLeft: 'auto', flexWrap: 'wrap' }}>
            <Tag type="red" size="sm">Block only</Tag>
            <Tag type="cool-gray" size="sm">Per-criterion exceptions</Tag>
            <Tag type="cool-gray" size="sm">Fail-open country lookups</Tag>
          </div>
        </div>

        <div style={{ marginTop: '20px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <InlineNotification
            kind="info"
            lowContrast
            hideCloseButton
            title="Evaluation notes"
            subtitle="Within a policy, a request is blocked when it matches a country, URL, or IP criterion. Each criterion has its own exception list: a country exception only clears country blocking, a URL exception only clears URL blocking, and an IP exception only clears IP blocking. An exception entry matches when any of its non-empty conditions matches (countries OR URLs OR IPs). When the client country cannot be resolved, the country field of an exception does not match, while its URL and IP fields still can. URL patterns are case-insensitive globs and are also evaluated after resolving . and .. and collapsing duplicate slashes. Host matching supports exact hosts, *.example.com (subdomains only), and * (all hosts)."
          />
          <InlineNotification
            kind="info"
            lowContrast
            hideCloseButton
            title="Country lookup fail-open"
            subtitle="When the client country cannot be resolved, country blocking does not apply (fail-open). URL and IP criteria are unaffected. A policy without block criteria is valid but does nothing."
          />
        </div>
      </SectionCard>

      <SectionCard
        title="ACL policies"
        description="Policies run top to bottom. Earlier policies have higher priority; use the arrows to reorder."
        action={
          <Tag type="cool-gray" size="sm">
            {policies.length} {policies.length === 1 ? 'policy' : 'policies'}
          </Tag>
        }
      >
        {renderPoliciesBody()}
      </SectionCard>

      <SaveActionBar
        isDirty={isDirty}
        isSaving={isSaving}
        onReset={handleReset}
        onSave={handleSave}
        saveLabel="Save changes"
        resetLabel="Reset"
      />

      <Modal
        open={policyModalOpen}
        modalHeading={editingIndex === null ? 'Add ACL policy' : 'Edit ACL policy'}
        primaryButtonText={editingIndex === null ? 'Add ACL' : 'Save ACL'}
        secondaryButtonText="Cancel"
        primaryButtonDisabled={!canSavePolicy}
        onRequestSubmit={handleSavePolicy}
        onRequestClose={closePolicyModal}
        size="lg"
      >
        <div style={{ maxHeight: '62vh', overflowY: 'auto', paddingRight: '4px' }}>
          {!canSavePolicy && (
            <div style={{ marginBottom: '16px' }}>
              <InlineNotification
                kind="warning"
                lowContrast
                hideCloseButton
                title="Hosts required"
                subtitle="Add at least one host on the Applied on tab before saving this ACL."
              />
            </div>
          )}

          <Tabs
            selectedIndex={activeTab}
            onChange={({ selectedIndex }) => setActiveTab(selectedIndex)}
          >
            <TabList aria-label="ACL policy sections" contained>
              <Tab>General</Tab>
              <Tab>Configuration</Tab>
              <Tab>Applied on</Tab>
            </TabList>

            <TabPanels>
              <TabPanel style={{ padding: '24px 0 0' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
                  <TextInput
                    id="acl-policy-name"
                    labelText="Name (optional)"
                    placeholder="Block WordPress probes"
                    value={draft.name}
                    onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                  />

                  <TextArea
                    id="acl-policy-description"
                    labelText="Description (optional)"
                    rows={3}
                    placeholder="Explain why this ACL exists"
                    value={draft.description}
                    onChange={(e) =>
                      setDraft((prev) => ({ ...prev, description: e.target.value }))
                    }
                  />

                  <StatusToggle
                    id="acl-policy-enabled"
                    toggled={draft.enabled}
                    onToggle={(checked) => setDraft((prev) => ({ ...prev, enabled: checked }))}
                    label="Policy enabled"
                    size="md"
                    description={
                      draft.enabled
                        ? 'This policy participates in evaluation.'
                        : 'This policy is kept but skipped during evaluation.'
                    }
                  />

                  {!draftHasBlockCriteria && (
                    <InlineNotification
                      kind="warning"
                      lowContrast
                      hideCloseButton
                      title="No block criteria"
                      subtitle="This policy has no country, URL, or IP block criteria, so it will be valid but will not block any traffic."
                    />
                  )}

                  <InlineNotification
                    kind="info"
                    lowContrast
                    hideCloseButton
                    title="Country lookup fail-open"
                    subtitle="If the client country cannot be resolved, the country criterion does not block. URL and IP criteria still apply."
                  />
                </div>
              </TabPanel>

              <TabPanel style={{ padding: '24px 0 0' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                  <SectionCard
                    title="Block Countries"
                    icon={Globe}
                    description="Requests from these countries are blocked. Country exceptions only clear country blocking."
                  >
                    <div style={chipRowStyle}>
                      {draft.block.countries.length === 0 ? (
                        <Tag type="outline" size="sm">No country blocks</Tag>
                      ) : (
                        draft.block.countries.map((code) => (
                          <CountryChip
                            key={code}
                            code={code}
                            onRemove={() =>
                              setDraft((prev) => ({
                                ...prev,
                                block: {
                                  ...prev.block,
                                  countries: prev.block.countries.filter((country) => country !== code),
                                },
                              }))
                            }
                          />
                        ))
                      )}
                    </div>

                    <div style={{ ...inputRowStyle, marginTop: '12px' }}>
                      <Button
                        kind="tertiary"
                        size="sm"
                        renderIcon={Add}
                        onClick={openCountryDialog}
                      >
                        Add block country
                      </Button>
                    </div>

                    {renderExceptionList('countries')}
                  </SectionCard>

                  <SectionCard
                    title="Block URLs"
                    icon={Url}
                    description="Case-insensitive glob patterns. A token ending in * matches by prefix; paths must start with /. Malformed patterns are rejected."
                  >
                    <div style={chipRowStyle}>
                      {draft.block.urls.length === 0 ? (
                        <Tag type="outline" size="sm">No URL blocks</Tag>
                      ) : (
                        draft.block.urls.map((url) => (
                          <DismissibleTag
                            key={url}
                            type="magenta"
                            size="sm"
                            text={url}
                            onClose={() => removeBlockUrl(url)}
                            dismissTooltipLabel={`Remove ${url}`}
                          />
                        ))
                      )}
                    </div>

                    <div style={{ ...inputRowStyle, marginTop: '12px' }}>
                      <div style={inputGrowStyle}>
                        <TextInput
                          id="acl-block-url-input"
                          labelText="URL pattern"
                          placeholder="/wp-admin*"
                          value={blockUrlInput}
                          onChange={(e) => {
                            setBlockUrlInput(e.target.value);
                            if (blockUrlError) setBlockUrlError('');
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault();
                              addBlockUrl();
                            }
                          }}
                          invalid={Boolean(blockUrlError)}
                          invalidText={blockUrlError}
                        />
                      </div>
                      <Button kind="secondary" size="md" onClick={addBlockUrl}>
                        Add
                      </Button>
                    </div>

                    {renderExceptionList('urls')}
                  </SectionCard>

                  <SectionCard
                    title="Block IPs"
                    icon={Network_3}
                    description="Accepts individual IPv4/IPv6 addresses and CIDR ranges in the same list. IP exceptions only clear IP blocking."
                  >
                    <div style={chipRowStyle}>
                      {draft.block.ips.length === 0 ? (
                        <Tag type="outline" size="sm">No IP blocks</Tag>
                      ) : (
                        draft.block.ips.map((ip) => (
                          <DismissibleTag
                            key={ip}
                            type="purple"
                            size="sm"
                            text={ip}
                            onClose={() => removeBlockIp(ip)}
                            dismissTooltipLabel={`Remove ${ip}`}
                          />
                        ))
                      )}
                    </div>

                    <div style={{ ...inputRowStyle, marginTop: '12px' }}>
                      <div style={inputGrowStyle}>
                        <TextInput
                          id="acl-block-ip-input"
                          labelText="IP address or CIDR"
                          placeholder="203.0.113.10 or 10.0.0.0/8"
                          value={blockIpInput}
                          onChange={(e) => {
                            setBlockIpInput(e.target.value);
                            if (blockIpError) setBlockIpError('');
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault();
                              addBlockIp();
                            }
                          }}
                          invalid={Boolean(blockIpError)}
                          invalidText={blockIpError}
                        />
                      </div>
                      <Button kind="secondary" size="md" onClick={addBlockIp}>
                        Add
                      </Button>
                    </div>

                    {renderExceptionList('ips')}
                  </SectionCard>
                </div>
              </TabPanel>

              <TabPanel style={{ padding: '24px 0 0' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '8px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <div>
                      <div style={fieldLabelStyle}>
                        Apply to websites: {selectedRouteHostCount}/{availableHosts.length}
                      </div>
                      <div style={helperStyle}>
                        Select one or more hosts from your routes, or add a host manually. At least
                        one host is required to save this ACL.
                      </div>
                    </div>
                    <Tag type={draft.hosts.length > 0 ? 'green' : 'red'} size="sm">
                      {draft.hosts.length} selected
                    </Tag>
                  </div>

                  {routesLoading ? (
                    <InlineLoading description="Loading route hosts..." />
                  ) : routesError ? (
                    <InlineNotification
                      kind="warning"
                      lowContrast
                      hideCloseButton
                      title="Could not load route hosts"
                      subtitle={`${routesError} You can still add hosts manually.`}
                    />
                  ) : (
                    <>
                      <Search
                        id="acl-host-search"
                        labelText="Search hosts"
                        placeholder="Search route hosts..."
                        size="sm"
                        value={hostSearch}
                        onChange={(e) => setHostSearch(e.target.value)}
                      />

                      <div style={hostListStyle}>
                        {filteredHosts.length === 0 ? (
                          <div style={{ fontSize: '12px', color: 'var(--cds-text-secondary)' }}>
                            No route hosts match the current search.
                          </div>
                        ) : (
                          filteredHosts.map((host, index) => (
                            <Checkbox
                              key={host}
                              id={`acl-route-host-${index}`}
                              labelText={host}
                              checked={draft.hosts.includes(host)}
                              onChange={(_event, state) =>
                                toggleHost(host, Boolean(state?.checked))
                              }
                            />
                          ))
                        )}
                      </div>
                    </>
                  )}

                  <div style={{ marginTop: '4px' }}>
                    <div style={fieldLabelStyle}>Add host manually</div>
                    <div style={inputRowStyle}>
                      <div style={inputGrowStyle}>
                        <TextInput
                          id="acl-manual-host-input"
                          labelText="Host"
                          placeholder="api.example.com, *.example.com, or *"
                          value={manualHostInput}
                          onChange={(e) => {
                            setManualHostInput(e.target.value);
                            if (manualHostError) setManualHostError('');
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault();
                              addManualHost();
                            }
                          }}
                          invalid={Boolean(manualHostError)}
                          invalidText={manualHostError}
                        />
                      </div>
                      <Button kind="secondary" size="md" onClick={addManualHost}>
                        Add
                      </Button>
                    </div>
                  </div>

                  <div>
                    <div style={fieldLabelStyle}>Selected hosts ({draft.hosts.length})</div>
                    <div style={chipRowStyle}>
                      {draft.hosts.length === 0 ? (
                        <Tag type="red" size="sm">At least one host required</Tag>
                      ) : (
                        draft.hosts.map((host) => (
                          <DismissibleTag
                            key={host}
                            type="blue"
                            size="sm"
                            text={host}
                            onClose={() => removeHost(host)}
                            dismissTooltipLabel={`Remove ${host}`}
                          />
                        ))
                      )}
                    </div>
                    <div style={helperStyle}>
                      Exact hosts match only that host. *.example.com matches subdomains but not the
                      apex. * applies the policy to every host.
                    </div>
                  </div>
                </div>
              </TabPanel>
            </TabPanels>
          </Tabs>
        </div>
      </Modal>

      <Modal
        open={isCountryDialogOpen}
        modalHeading="Add block countries"
        primaryButtonText="Apply"
        secondaryButtonText="Cancel"
        onRequestSubmit={commitCountryDialog}
        onRequestClose={closeCountryDialog}
        size="lg"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', maxHeight: '60vh' }}>
          <p style={{ ...helperStyle, marginTop: 0 }}>
            Requests from the selected countries will be blocked unless a matching country
            exception applies.
          </p>

          <Search
            id="acl-country-search"
            labelText="Search countries"
            placeholder="Search countries..."
            size="sm"
            value={countrySearch}
            onChange={(e) => setCountrySearch(e.target.value)}
          />

          <div style={countryGridStyle}>
            {filteredCountries.length === 0 ? (
              <div style={{ fontSize: '12px', color: 'var(--cds-text-secondary)' }}>
                No countries match the current search.
              </div>
            ) : (
              filteredCountries.map(([code, name]) => (
                <Checkbox
                  key={code}
                  id={`acl-country-dialog-${code}`}
                  labelText={`${name} (${code})`}
                  checked={countrySelection.includes(code)}
                  onChange={() => toggleCountrySelection(code)}
                />
              ))
            )}
          </div>
        </div>
      </Modal>

      <Modal
        open={exceptionDialog !== null}
        modalHeading={
          exceptionDialog
            ? `${exceptionDialog.index === null ? 'Add' : 'Edit'} ${exceptionTargetLabel(
                exceptionDialog.target
              )} exception`
            : 'Exception'
        }
        primaryButtonText="Apply"
        secondaryButtonText="Cancel"
        primaryButtonDisabled={!exceptionFormHasConditions}
        onRequestSubmit={commitExceptionDialog}
        onRequestClose={resetExceptionDialog}
        size="lg"
      >
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '16px',
            maxHeight: '62vh',
            overflowY: 'auto',
            paddingRight: '4px',
          }}
        >
          <InlineNotification
            kind="info"
            lowContrast
            hideCloseButton
            title="Exception matching"
            subtitle="An exception matches when any of its conditions matches. Exceptions only apply to the block criterion they belong to."
          />

          <div>
            <div style={fieldLabelStyle}>Countries</div>
            <div style={chipRowStyle}>
              {exceptionForm.countries.length === 0 ? (
                <Tag type="outline" size="sm">No countries</Tag>
              ) : (
                exceptionForm.countries.map((code) => (
                  <CountryChip
                    key={code}
                    code={code}
                    onRemove={() => toggleExceptionCountry(code)}
                  />
                ))
              )}
            </div>
            <div style={{ marginTop: '8px' }}>
              <Search
                id="acl-exception-country-search"
                labelText="Search countries"
                placeholder="Search countries..."
                size="sm"
                value={exceptionCountrySearch}
                onChange={(e) => setExceptionCountrySearch(e.target.value)}
              />
            </div>
            <div style={{ ...countryGridStyle, marginTop: '8px', maxHeight: '180px' }}>
              {filteredExceptionCountries.length === 0 ? (
                <div style={{ fontSize: '12px', color: 'var(--cds-text-secondary)' }}>
                  No countries match the current search.
                </div>
              ) : (
                filteredExceptionCountries.map(([code, name]) => (
                  <Checkbox
                    key={code}
                    id={`acl-exception-country-${code}`}
                    labelText={`${name} (${code})`}
                    checked={exceptionForm.countries.includes(code)}
                    onChange={() => toggleExceptionCountry(code)}
                  />
                ))
              )}
            </div>
          </div>

          <div>
            <div style={fieldLabelStyle}>URLs</div>
            <div style={chipRowStyle}>
              {exceptionForm.urls.length === 0 ? (
                <Tag type="outline" size="sm">No URLs</Tag>
              ) : (
                exceptionForm.urls.map((url) => (
                  <DismissibleTag
                    key={url}
                    type="magenta"
                    size="sm"
                    text={url}
                    onClose={() => removeExceptionUrl(url)}
                    dismissTooltipLabel={`Remove ${url}`}
                  />
                ))
              )}
            </div>
            <div style={{ ...inputRowStyle, marginTop: '8px' }}>
              <div style={inputGrowStyle}>
                <TextInput
                  id="acl-exception-url-input"
                  labelText="URL pattern"
                  placeholder="/wp-admin/health*"
                  value={exceptionUrlInput}
                  onChange={(e) => {
                    setExceptionUrlInput(e.target.value);
                    if (exceptionUrlError) setExceptionUrlError('');
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addExceptionUrl();
                    }
                  }}
                  invalid={Boolean(exceptionUrlError)}
                  invalidText={exceptionUrlError}
                />
              </div>
              <Button kind="secondary" size="md" onClick={addExceptionUrl}>
                Add
              </Button>
            </div>
          </div>

          <div>
            <div style={fieldLabelStyle}>IPs</div>
            <div style={chipRowStyle}>
              {exceptionForm.ips.length === 0 ? (
                <Tag type="outline" size="sm">No IPs</Tag>
              ) : (
                exceptionForm.ips.map((ip) => (
                  <DismissibleTag
                    key={ip}
                    type="purple"
                    size="sm"
                    text={ip}
                    onClose={() => removeExceptionIp(ip)}
                    dismissTooltipLabel={`Remove ${ip}`}
                  />
                ))
              )}
            </div>
            <div style={{ ...inputRowStyle, marginTop: '8px' }}>
              <div style={inputGrowStyle}>
                <TextInput
                  id="acl-exception-ip-input"
                  labelText="IP address or CIDR"
                  placeholder="203.0.113.10 or 10.0.0.0/8"
                  value={exceptionIpInput}
                  onChange={(e) => {
                    setExceptionIpInput(e.target.value);
                    if (exceptionIpError) setExceptionIpError('');
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addExceptionIp();
                    }
                  }}
                  invalid={Boolean(exceptionIpError)}
                  invalidText={exceptionIpError}
                />
              </div>
              <Button kind="secondary" size="md" onClick={addExceptionIp}>
                Add
              </Button>
            </div>
          </div>
        </div>
      </Modal>

      <Modal
        open={deleteIndex !== null}
        danger
        modalHeading="Delete ACL policy"
        primaryButtonText="Delete"
        secondaryButtonText="Cancel"
        onRequestSubmit={handleConfirmDelete}
        onRequestClose={() => setDeleteIndex(null)}
        size="sm"
      >
        <div style={{ padding: '8px 0' }}>
          <p style={{ fontSize: '14px', color: 'var(--cds-text-primary)' }}>
            Delete{' '}
            <strong>
              {deleteIndex !== null
                ? policies[deleteIndex]?.name || `ACL ${deleteIndex + 1}`
                : 'this policy'}
            </strong>
            ?
          </p>
          <p style={{ fontSize: '14px', color: 'var(--cds-text-secondary)', marginTop: '8px' }}>
            The policy is removed from the configuration when you save changes.
          </p>
        </div>
      </Modal>
    </div>
  );
};

export default AclPoliciesPage;
