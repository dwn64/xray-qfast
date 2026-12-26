import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import dayjs from 'dayjs';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Col,
  ConfigProvider,
  Dropdown,
  Empty,
  Input,
  Layout,
  Modal,
  Progress,
  Result,
  Row,
  Select,
  Space,
  Spin,
  Statistic,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { MenuProps, TableColumnsType } from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  CheckCircleOutlined,
  CodeOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  EditOutlined,
  ExportOutlined,
  ImportOutlined,
  MoreOutlined,
  PartitionOutlined,
  PauseCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  RetweetOutlined,
  SearchOutlined,
  SyncOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import { keys } from '@/api/queryKeys';
import {
  addNftRule,
  applyNftEngine,
  applyNftSysctl,
  bulkNftRules,
  deleteNftRule,
  exportNftBackup,
  fetchNftInspect,
  fetchNftOverview,
  flushNftEngine,
  importNftBackup,
  probeNftRule,
  quickAddNftRules,
  reorderNftRules,
  resetNftRuleTraffic,
  saveNftConfig,
  setNftRuleEnable,
  updateNftRule,
} from '@/api/nftForward';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { usePageTitle } from '@/hooks/usePageTitle';
import { useTheme } from '@/hooks/useTheme';
import AppSidebar from '@/layouts/AppSidebar';
import {
  parseTargetsJson,
  type NftForwardConfig,
  type NftForwardRule,
  type NftForwardRuleView,
} from '@/schemas/nftForward';
import { ClipboardManager, SizeFormatter } from '@/utils';
import { setMessageInstance } from '@/utils/messageBus';
import NftEngineTab from './NftEngineTab';
import { NftConntrackTab, NftInspectorTab } from './NftInspectorAndConntrack';
import { NftImportModal, NftQuickAddModal } from './NftQuickAddModal';
import NftRuleModal from './NftRuleModal';
import './NftForwardPage.css';

function triggerBlobDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function NftForwardPage() {
  usePageTitle();
  const { t } = useTranslation();
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const { isMobile } = useMediaQuery();
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const queryClient = useQueryClient();

  const [activeTab, setActiveTab] = useState('rules');
  const [searchText, setSearchText] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [modeFilter, setModeFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedIds, setSelectedIds] = useState<number[]>([]);

  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<NftForwardRuleView | null>(null);
  const [isCloneRule, setIsCloneRule] = useState(false);
  const [quickAddOpen, setQuickAddOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [snippetRule, setSnippetRule] = useState<NftForwardRuleView | null>(null);
  const [groupPromptOpen, setGroupPromptOpen] = useState(false);
  const [batchGroupValue, setBatchGroupValue] = useState('');
  const [probingRuleId, setProbingRuleId] = useState<number | null>(null);

  const overviewQuery = useQuery({
    queryKey: keys.nftForward.overview(),
    queryFn: fetchNftOverview,
    refetchInterval: 5000,
  });

  const invalidateAll = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: keys.nftForward.root() });
  }, [queryClient]);

  const applyMut = useMutation({
    mutationFn: applyNftEngine,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.applied'));
        invalidateAll();
      }
    },
  });

  const flushMut = useMutation({
    mutationFn: flushNftEngine,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.flushed'));
        invalidateAll();
      }
    },
  });

  const configMut = useMutation({
    mutationFn: saveNftConfig,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.configSaved'));
        invalidateAll();
      }
    },
  });

  const sysctlMut = useMutation({
    mutationFn: applyNftSysctl,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.sysctlUpdated'));
        invalidateAll();
      }
    },
  });

  const saveRuleMut = useMutation({
    mutationFn: ({ payload, id }: { payload: NftForwardRule; id: number | null }) =>
      id ? updateNftRule(id, payload) : addNftRule(payload),
    onSuccess: (msg, vars) => {
      if (msg?.success) {
        messageApi.success(
          t(vars.id ? 'pages.nftForward.toasts.ruleUpdated' : 'pages.nftForward.toasts.ruleAdded'),
        );
        invalidateAll();
      }
    },
  });

  const toggleRuleMut = useMutation({
    mutationFn: ({ id, enable }: { id: number; enable: boolean }) => setNftRuleEnable(id, enable),
    onSuccess: (msg) => {
      if (msg?.success) invalidateAll();
    },
  });

  const deleteRuleMut = useMutation({
    mutationFn: deleteNftRule,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.ruleDeleted'));
        invalidateAll();
      }
    },
  });

  const resetTrafficMut = useMutation({
    mutationFn: resetNftRuleTraffic,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.trafficReset'));
        invalidateAll();
      }
    },
  });

  const reorderMut = useMutation({
    mutationFn: reorderNftRules,
    onSuccess: (msg) => {
      if (msg?.success) invalidateAll();
    },
  });

  const quickAddMut = useMutation({
    mutationFn: quickAddNftRules,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(
          t('pages.nftForward.toasts.bulkCompleted', { count: msg.obj?.affected ?? 0 }),
        );
        invalidateAll();
      }
    },
  });

  const bulkMut = useMutation({
    mutationFn: bulkNftRules,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(
          t('pages.nftForward.toasts.bulkCompleted', { count: msg.obj?.affected ?? 0 }),
        );
        setSelectedIds([]);
        invalidateAll();
      }
    },
  });

  const importMut = useMutation({
    mutationFn: importNftBackup,
    onSuccess: (msg) => {
      if (msg?.success) {
        messageApi.success(t('pages.nftForward.toasts.imported'));
        invalidateAll();
      }
    },
  });

  const overview = overviewQuery.data;
  const rules = useMemo(() => overview?.rules ?? [], [overview?.rules]);
  const groups = useMemo(() => overview?.groups ?? [], [overview?.groups]);
  const interfaces = useMemo(() => overview?.interfaces ?? [], [overview?.interfaces]);
  const engine = overview?.engine;

  const filteredRules = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return rules.filter((r) => {
      if (groupFilter && r.groupName !== groupFilter) return false;
      if (modeFilter && r.mode !== modeFilter) return false;
      if (statusFilter) {
        if (statusFilter === 'active' && (!r.enabled || r.pausedReason !== '')) return false;
        if (statusFilter === 'disabled' && r.enabled) return false;
        if (statusFilter === 'paused' && r.pausedReason === '') return false;
        if (statusFilter === 'unhealthy' && r.healthStatus !== 'unhealthy') return false;
      }
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.groupName.toLowerCase().includes(q) ||
        r.listenPort.toLowerCase().includes(q) ||
        r.targetAddr.toLowerCase().includes(q) ||
        r.resolvedIpv4.toLowerCase().includes(q) ||
        r.resolvedIpv6.toLowerCase().includes(q) ||
        r.note.toLowerCase().includes(q) ||
        r.targetsJson.toLowerCase().includes(q)
      );
    });
  }, [rules, searchText, groupFilter, modeFilter, statusFilter]);

  function openCreateModal() {
    setEditingRule(null);
    setIsCloneRule(false);
    setRuleModalOpen(true);
  }

  function openEditModal(rule: NftForwardRuleView) {
    setEditingRule(rule);
    setIsCloneRule(false);
    setRuleModalOpen(true);
  }

  function openCloneModal(rule: NftForwardRuleView) {
    setEditingRule(rule);
    setIsCloneRule(true);
    setRuleModalOpen(true);
  }

  async function handleProbeSingle(rule: NftForwardRuleView) {
    setProbingRuleId(rule.id);
    try {
      const res = await probeNftRule(rule.id);
      if (res.success && res.obj) {
        const rep = res.obj;
        if (rep.healthStatus === 'healthy') {
          messageApi.success(
            t('pages.nftForward.form.probeSuccess', {
              ms: rep.latencyMs,
              ip: rep.resolvedIpv4 || rep.resolvedIpv6 || rule.targetAddr || '127.0.0.1',
            }),
          );
        } else {
          messageApi.warning(
            t('pages.nftForward.form.probeFailed', {
              error: rep.healthError || rep.healthStatus,
            }),
          );
        }
        invalidateAll();
      }
    } finally {
      setProbingRuleId(null);
    }
  }

  function handleMoveRule(rule: NftForwardRuleView, delta: -1 | 1) {
    const idx = rules.findIndex((r) => r.id === rule.id);
    const swapIdx = idx + delta;
    if (idx < 0 || swapIdx < 0 || swapIdx >= rules.length) return;
    const ids = rules.map((r) => r.id);
    [ids[idx], ids[swapIdx]] = [ids[swapIdx], ids[idx]];
    void reorderMut.mutateAsync(ids);
  }

  function confirmFlushEngine() {
    const tbl = overview?.config.nftTableName || 'xui_nft_forward';
    modal.confirm({
      title: t('pages.nftForward.actions.flushConfirmTitle'),
      content: t('pages.nftForward.actions.flushConfirmDesc', { table: tbl }),
      okText: t('confirm'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        await flushMut.mutateAsync();
      },
    });
  }

  function confirmDeleteRule(rule: NftForwardRuleView) {
    modal.confirm({
      title: t('pages.nftForward.actions.deleteConfirmTitle', { name: rule.name }),
      okText: t('delete'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        await deleteRuleMut.mutateAsync(rule.id);
      },
    });
  }

  function confirmResetTraffic(rule: NftForwardRuleView) {
    modal.confirm({
      title: t('pages.nftForward.actions.resetConfirmTitle', { name: rule.name }),
      okText: t('reset'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        await resetTrafficMut.mutateAsync(rule.id);
      },
    });
  }

  async function handleExportJson() {
    try {
      const backup = await exportNftBackup();
      const stamp = dayjs().format('YYYYMMDD-HHmmss');
      triggerBlobDownload(
        `xui-nft-forward-backup-${stamp}.json`,
        JSON.stringify(backup, null, 2),
        'application/json',
      );
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  }

  async function handleDownloadNftScript(preloaded?: string) {
    try {
      const script = preloaded ?? (await fetchNftInspect()).compiledScript;
      const tbl = overview?.config.nftTableName || 'xui_nft_forward';
      triggerBlobDownload(`${tbl}.nft`, script, 'text/plain;charset=utf-8');
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  }

  function renderTargetCell(row: NftForwardRuleView) {
    if (row.mode === 'redirect') {
      return (
        <div>
          <Tag color="cyan">{t('pages.nftForward.modes.redirect')}</Tag>
          <span className="nft-endpoint-mono">127.0.0.1:{row.targetPort}</span>
        </div>
      );
    }
    if (row.mode === 'load_balance') {
      const backends = parseTargetsJson(row.targetsJson).filter((b) => b.enabled !== false);
      const strategyKey = `pages.nftForward.lbStrategies.${row.lbStrategy}` as const;
      return (
        <div>
          <Space size={4} wrap>
            <Tag color="purple">{t(strategyKey)}</Tag>
            <Tag>{t('pages.nftForward.form.backendsCount', { count: backends.length })}</Tag>
          </Space>
          <div className="nft-subtext nft-endpoint-mono">
            {backends
              .slice(0, 2)
              .map((b) => `${b.address}:${b.port}${b.backup ? '(B)' : ''}`)
              .join(', ')}
            {backends.length > 2 ? ` +${backends.length - 2}` : ''}
          </div>
        </div>
      );
    }

    const portLabel =
      row.targetPortEnd > 0
        ? `:${row.targetPort}-${row.targetPortEnd}`
        : row.targetPort > 0
          ? `:${row.targetPort}`
          : ` (${t('pages.nftForward.form.samePortRange')})`;
    const resolved = [row.resolvedIpv4, row.resolvedIpv6].filter(Boolean).join(' / ');
    return (
      <div>
        <div className="nft-endpoint-mono">
          {row.targetAddr}
          {portLabel}
        </div>
        <div className="nft-subtext">
          {resolved && resolved !== row.targetAddr ? `DDNS → ${resolved} · ` : ''}
          {row.snatMode === 'snat'
            ? `SNAT ${row.snatAddr || row.snatAddrV6}`
            : row.snatMode === 'none'
              ? 'Transparent'
              : 'Masquerade'}
        </div>
      </div>
    );
  }

  function renderHealthCell(row: NftForwardRuleView) {
    const status = row.healthStatus || 'unknown';
    const color =
      status === 'healthy'
        ? 'success'
        : status === 'degraded'
          ? 'warning'
          : status === 'unhealthy'
            ? 'error'
            : 'default';
    const labelKey = `pages.nftForward.statuses.${status}` as const;
    return (
      <Space size={4}>
        <Tooltip title={row.healthError || row.resolveError || undefined}>
          <Tag color={color} style={{ margin: 0 }}>
            {t(labelKey)}
            {row.latencyMs > 0 ? ` · ${row.latencyMs}ms` : ''}
          </Tag>
        </Tooltip>
        <Button
          htmlType="button"
          type="text"
          size="small"
          loading={probingRuleId === row.id}
          icon={<ThunderboltOutlined aria-hidden />}
          aria-label={`${t('pages.nftForward.actions.probeNow')}: ${row.name}`}
          title={t('pages.nftForward.actions.probeNow')}
          onClick={() => void handleProbeSingle(row)}
        />
      </Space>
    );
  }

  function renderStatusCell(row: NftForwardRuleView) {
    if (!row.enabled) {
      return <Tag color="default">{t('pages.nftForward.statuses.disabled')}</Tag>;
    }
    if (row.pausedReason === 'quota_exceeded') {
      return (
        <Tag icon={<PauseCircleOutlined aria-hidden />} color="warning">
          {t('pages.nftForward.statuses.quota_exceeded')}
        </Tag>
      );
    }
    if (row.pausedReason === 'expired') {
      return (
        <Tag icon={<PauseCircleOutlined aria-hidden />} color="error">
          {t('pages.nftForward.statuses.expired')}
        </Tag>
      );
    }
    return (
      <div>
        <Tag icon={<CheckCircleOutlined aria-hidden />} color="success">
          {t('pages.nftForward.statuses.active')}
        </Tag>
        {row.activeConns > 0 && (
          <div className="nft-subtext">
            {t('pages.nftForward.form.activeConnsBadge', { count: row.activeConns })}
          </div>
        )}
      </div>
    );
  }

  function rowMenuItems(row: NftForwardRuleView, idx: number): MenuProps['items'] {
    return [
      {
        key: 'edit',
        icon: <EditOutlined aria-hidden />,
        label: t('pages.nftForward.actions.editRule'),
        onClick: () => openEditModal(row),
      },
      {
        key: 'clone',
        icon: <CopyOutlined aria-hidden />,
        label: t('pages.nftForward.actions.cloneRule'),
        onClick: () => openCloneModal(row),
      },
      {
        key: 'probe',
        icon: <ThunderboltOutlined aria-hidden />,
        label: t('pages.nftForward.actions.probeNow'),
        onClick: () => void handleProbeSingle(row),
      },
      {
        key: 'snippet',
        icon: <CodeOutlined aria-hidden />,
        label: t('pages.nftForward.actions.viewSnippet'),
        disabled: !row.nftSnippet,
        onClick: () => setSnippetRule(row),
      },
      {
        key: 'moveUp',
        icon: <ArrowUpOutlined aria-hidden />,
        label: t('pages.nftForward.actions.moveUp'),
        disabled: idx <= 0,
        onClick: () => handleMoveRule(row, -1),
      },
      {
        key: 'moveDown',
        icon: <ArrowDownOutlined aria-hidden />,
        label: t('pages.nftForward.actions.moveDown'),
        disabled: idx < 0 || idx >= rules.length - 1,
        onClick: () => handleMoveRule(row, 1),
      },
      {
        key: 'reset',
        icon: <RetweetOutlined aria-hidden />,
        label: t('pages.nftForward.actions.resetTraffic'),
        onClick: () => confirmResetTraffic(row),
      },
      { type: 'divider' },
      {
        key: 'delete',
        icon: <DeleteOutlined aria-hidden />,
        label: t('delete'),
        danger: true,
        onClick: () => confirmDeleteRule(row),
      },
    ];
  }

  const columns: TableColumnsType<NftForwardRuleView> = [
    {
      title: t('enable'),
      dataIndex: 'enabled',
      key: 'enabled',
      width: 72,
      render: (enabled: boolean, row) => (
        <Switch
          size="small"
          checked={enabled}
          aria-label={`${t('enable')}: ${row.name}`}
          onChange={(val) => void toggleRuleMut.mutateAsync({ id: row.id, enable: val })}
        />
      ),
    },
    {
      title: t('pages.nftForward.columns.order'),
      dataIndex: 'sortOrder',
      key: 'sortOrder',
      width: 64,
      render: (ord: number) => <Typography.Text type="secondary">#{ord}</Typography.Text>,
    },
    {
      title: t('pages.nftForward.columns.name'),
      dataIndex: 'name',
      key: 'name',
      render: (name: string, row) => (
        <div>
          <Space size={6} wrap>
            <Typography.Text strong>{name}</Typography.Text>
            {row.groupName && <Tag color="geekblue">{row.groupName}</Tag>}
          </Space>
          {row.note && <div className="nft-subtext">{row.note}</div>}
        </div>
      ),
    },
    {
      title: t('pages.nftForward.columns.listen'),
      key: 'listen',
      render: (_v, row) => (
        <div>
          <Space size={4}>
            <Tag
              color={row.protocol === 'tcp' ? 'blue' : row.protocol === 'udp' ? 'purple' : 'cyan'}
            >
              {row.protocol === 'both' ? 'TCP+UDP' : row.protocol.toUpperCase()}
            </Tag>
            <span className="nft-endpoint-mono">
              {row.listenAddr ? `${row.listenAddr}:` : ':'}
              {row.listenPort}
            </span>
          </Space>
          {row.listenInterface && <div className="nft-subtext">iface: {row.listenInterface}</div>}
        </div>
      ),
    },
    {
      title: t('pages.nftForward.columns.target'),
      key: 'target',
      render: (_v, row) => renderTargetCell(row),
    },
    {
      title: t('pages.nftForward.columns.health'),
      key: 'health',
      width: 175,
      render: (_v, row) => renderHealthCell(row),
    },
    {
      title: t('pages.nftForward.columns.traffic'),
      key: 'traffic',
      width: 220,
      render: (_v, row) => {
        const used = row.upBytes + row.downBytes;
        const pct =
          row.quotaBytes > 0 ? Math.min(100, Math.round((used / row.quotaBytes) * 100)) : 0;
        return (
          <div>
            <div style={{ fontSize: 12.5 }}>
              <ArrowUpOutlined aria-hidden /> {SizeFormatter.sizeFormat(row.upSpeedBps)}/s ·{' '}
              <ArrowDownOutlined aria-hidden /> {SizeFormatter.sizeFormat(row.downSpeedBps)}/s
            </div>
            <div className="nft-subtext">
              {SizeFormatter.sizeFormat(used)}
              {row.quotaBytes > 0 ? ` / ${SizeFormatter.sizeFormat(row.quotaBytes)}` : ''}
            </div>
            {row.quotaBytes > 0 && <Progress percent={pct} size="small" showInfo={false} />}
          </div>
        );
      },
    },
    {
      title: t('pages.nftForward.columns.status'),
      key: 'status',
      width: 150,
      render: (_v, row) => renderStatusCell(row),
    },
    {
      title: t('pages.nftForward.columns.actions'),
      key: 'actions',
      width: 112,
      render: (_v, row) => {
        const fullIdx = rules.findIndex((item) => item.id === row.id);
        return (
          <Space size={2}>
            <Tooltip title={t('pages.nftForward.actions.editRule')}>
              <Button
                htmlType="button"
                type="text"
                size="small"
                icon={<EditOutlined aria-hidden />}
                aria-label={`${t('pages.nftForward.actions.editRule')}: ${row.name}`}
                onClick={() => openEditModal(row)}
              />
            </Tooltip>
            <Dropdown trigger={['click']} menu={{ items: rowMenuItems(row, fullIdx) }}>
              <Button
                htmlType="button"
                type="text"
                size="small"
                icon={<MoreOutlined aria-hidden />}
                aria-label={`${t('more')}: ${row.name}`}
              />
            </Dropdown>
          </Space>
        );
      },
    },
  ];

  const backupMenuItems: MenuProps['items'] = [
    {
      key: 'exportJson',
      icon: <ExportOutlined aria-hidden />,
      label: t('pages.nftForward.actions.exportJson'),
      onClick: () => void handleExportJson(),
    },
    {
      key: 'importJson',
      icon: <ImportOutlined aria-hidden />,
      label: t('pages.nftForward.actions.importJson'),
      onClick: () => setImportOpen(true),
    },
    {
      key: 'downloadNft',
      icon: <DownloadOutlined aria-hidden />,
      label: t('pages.nftForward.actions.downloadNft'),
      onClick: () => void handleDownloadNftScript(),
    },
  ];

  const pageClass = useMemo(() => {
    const classes = ['nft-forward-page'];
    if (isDark) classes.push('is-dark');
    if (isUltra) classes.push('is-ultra');
    return classes.join(' ');
  }, [isDark, isUltra]);

  const fetched = overviewQuery.data !== undefined || overviewQuery.isError;
  const fetchError = overviewQuery.error ? (overviewQuery.error as Error).message : '';

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      {modalContextHolder}
      <Layout className={pageClass}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <Spin
              aria-live="off"
              spinning={!fetched}
              delay={200}
              description={t('loading')}
              size="large"
            >
              {!fetched ? (
                <div className="loading-spacer" />
              ) : fetchError || !overview || !engine ? (
                <Result
                  status="error"
                  title={t('somethingWentWrong')}
                  subTitle={fetchError}
                  extra={
                    <Button
                      type="primary"
                      loading={overviewQuery.isFetching}
                      onClick={() => void overviewQuery.refetch()}
                    >
                      {t('refresh')}
                    </Button>
                  }
                />
              ) : (
                <Row gutter={[isMobile ? 8 : 16, isMobile ? 8 : 12]}>
                  <Col span={24}>
                    <Card size="small" className="summary-card">
                      <div className="nft-header-bar" style={{ marginBottom: 12 }}>
                        <div className="nft-header-title">
                          <h2>
                            <PartitionOutlined aria-hidden style={{ marginInlineEnd: 8 }} />
                            {t('pages.nftForward.title')}
                          </h2>
                          <div className="nft-header-subtitle">
                            {t('pages.nftForward.subtitle')}
                          </div>
                        </div>
                        <Space wrap>
                          <Tag color="geekblue">inet {overview.config.nftTableName}</Tag>
                          <Button
                            htmlType="button"
                            type="primary"
                            icon={<SyncOutlined aria-hidden />}
                            loading={applyMut.isPending}
                            onClick={() => void applyMut.mutateAsync()}
                          >
                            {t('pages.nftForward.actions.applyNow')}
                          </Button>
                          {overview.config.enabled && (
                            <Button
                              htmlType="button"
                              danger
                              icon={<PoweroffOutlined aria-hidden />}
                              loading={flushMut.isPending}
                              onClick={confirmFlushEngine}
                            >
                              {t('pages.nftForward.actions.flushEngine')}
                            </Button>
                          )}
                        </Space>
                      </div>

                      {engine.lastApplyError && (
                        <Alert
                          type="error"
                          showIcon
                          title={engine.lastApplyError}
                          style={{ marginBottom: 12 }}
                        />
                      )}

                      <Row gutter={[16, 12]}>
                        <Col xs={12} md={6}>
                          <Statistic
                            title={t('pages.nftForward.stats.engineState')}
                            value={
                              !engine.nftAvailable
                                ? t('pages.nftForward.stats.nftMissing')
                                : overview.config.enabled
                                  ? t('pages.nftForward.stats.engineActive')
                                  : t('pages.nftForward.stats.engineStopped')
                            }
                            styles={{
                              content: {
                                color: !engine.nftAvailable
                                  ? '#ff4d4f'
                                  : overview.config.enabled
                                    ? '#52c41a'
                                    : undefined,
                              },
                            }}
                          />
                          <Space size={4} wrap>
                            <Tag color={engine.sysctl.ipv4Forward ? 'success' : 'warning'}>
                              IPv4 {engine.sysctl.ipv4Forward ? 'ON' : 'OFF'}
                            </Tag>
                            <Tag color={engine.sysctl.ipv6Forward ? 'success' : 'default'}>
                              IPv6 {engine.sysctl.ipv6Forward ? 'ON' : 'OFF'}
                            </Tag>
                          </Space>
                        </Col>

                        <Col xs={12} md={6}>
                          <Statistic
                            title={t('pages.nftForward.stats.activeRules')}
                            value={`${engine.activeRuleCount} / ${engine.totalRuleCount}`}
                          />
                          <Space size={4} wrap>
                            <Tag color="success">
                              {t('pages.nftForward.stats.healthyBadge', {
                                count: engine.healthyCount,
                              })}
                            </Tag>
                            {engine.unhealthyCount > 0 && (
                              <Tag color="error">
                                {t('pages.nftForward.stats.unhealthyBadge', {
                                  count: engine.unhealthyCount,
                                })}
                              </Tag>
                            )}
                            {engine.pausedCount > 0 && (
                              <Tag color="warning">
                                {t('pages.nftForward.stats.pausedBadge', {
                                  count: engine.pausedCount,
                                })}
                              </Tag>
                            )}
                          </Space>
                        </Col>

                        <Col xs={12} md={6}>
                          <Statistic
                            title={t('pages.nftForward.stats.liveThroughput')}
                            value={0}
                            formatter={() => (
                              <span style={{ fontSize: 17 }}>
                                <ArrowUpOutlined aria-hidden />{' '}
                                {SizeFormatter.sizeFormat(engine.totalUpSpeedBps)}/s
                                {' · '}
                                <ArrowDownOutlined aria-hidden />{' '}
                                {SizeFormatter.sizeFormat(engine.totalDownSpeedBps)}/s
                              </span>
                            )}
                          />
                        </Col>

                        <Col xs={12} md={6}>
                          <Statistic
                            title={t('pages.nftForward.stats.totalTraffic')}
                            value={SizeFormatter.sizeFormat(
                              engine.totalUpBytes + engine.totalDownBytes,
                            )}
                          />
                          <div className="nft-subtext">
                            ↑ {SizeFormatter.sizeFormat(engine.totalUpBytes)} / ↓{' '}
                            {SizeFormatter.sizeFormat(engine.totalDownBytes)}
                          </div>
                        </Col>
                      </Row>
                    </Card>
                  </Col>

                  <Col span={24}>
                    <Tabs
                      activeKey={activeTab}
                      onChange={setActiveTab}
                      items={[
                        {
                          key: 'rules',
                          label: t('pages.nftForward.tabs.rules'),
                          children: (
                            <Card size="small">
                              <div className="nft-toolbar" style={{ marginBottom: 12 }}>
                                <Space wrap>
                                  <Button
                                    htmlType="button"
                                    type="primary"
                                    icon={<PlusOutlined aria-hidden />}
                                    onClick={openCreateModal}
                                  >
                                    {t('pages.nftForward.actions.addRule')}
                                  </Button>
                                  <Button
                                    htmlType="button"
                                    icon={<ImportOutlined aria-hidden />}
                                    onClick={() => setQuickAddOpen(true)}
                                  >
                                    {t('pages.nftForward.actions.quickAdd')}
                                  </Button>
                                  <Dropdown trigger={['click']} menu={{ items: backupMenuItems }}>
                                    <Button
                                      htmlType="button"
                                      icon={<DownloadOutlined aria-hidden />}
                                      aria-label={t('pages.nftForward.actions.exportJson')}
                                    >
                                      {t('pages.nftForward.actions.exportJson')}
                                    </Button>
                                  </Dropdown>
                                </Space>

                                <div role="search" className="nft-toolbar-search">
                                  <Input
                                    allowClear
                                    prefix={<SearchOutlined aria-hidden />}
                                    placeholder={t('pages.nftForward.filters.searchPlaceholder')}
                                    aria-label={t('search')}
                                    value={searchText}
                                    onChange={(e) => setSearchText(e.target.value)}
                                    style={{ width: isMobile ? '100%' : 230 }}
                                  />
                                  <Select
                                    value={groupFilter}
                                    onChange={setGroupFilter}
                                    aria-label={t('pages.nftForward.filters.allGroups')}
                                    options={[
                                      {
                                        value: '',
                                        label: t('pages.nftForward.filters.allGroups'),
                                      },
                                      ...groups.map((g) => ({ value: g, label: g })),
                                    ]}
                                    style={{ minWidth: 130 }}
                                  />
                                  <Select
                                    value={modeFilter}
                                    onChange={setModeFilter}
                                    aria-label={t('pages.nftForward.filters.allModes')}
                                    options={[
                                      { value: '', label: t('pages.nftForward.filters.allModes') },
                                      { value: 'dnat', label: t('pages.nftForward.modes.dnat') },
                                      {
                                        value: 'redirect',
                                        label: t('pages.nftForward.modes.redirect'),
                                      },
                                      {
                                        value: 'load_balance',
                                        label: t('pages.nftForward.modes.load_balance'),
                                      },
                                    ]}
                                    style={{ minWidth: 150 }}
                                  />
                                  <Select
                                    value={statusFilter}
                                    onChange={setStatusFilter}
                                    aria-label={t('pages.nftForward.filters.allStatuses')}
                                    options={[
                                      {
                                        value: '',
                                        label: t('pages.nftForward.filters.allStatuses'),
                                      },
                                      {
                                        value: 'active',
                                        label: t('pages.nftForward.statuses.active'),
                                      },
                                      {
                                        value: 'paused',
                                        label: t('pages.nftForward.statuses.quota_exceeded'),
                                      },
                                      {
                                        value: 'unhealthy',
                                        label: t('pages.nftForward.statuses.unhealthy'),
                                      },
                                      {
                                        value: 'disabled',
                                        label: t('pages.nftForward.statuses.disabled'),
                                      },
                                    ]}
                                    style={{ minWidth: 135 }}
                                  />
                                  <Button
                                    htmlType="button"
                                    icon={<ReloadOutlined aria-hidden />}
                                    loading={overviewQuery.isFetching}
                                    aria-label={t('refresh')}
                                    onClick={() => void overviewQuery.refetch()}
                                  />
                                </div>
                              </div>

                              {selectedIds.length > 0 && (
                                <div className="nft-batch-bar">
                                  <Tag color="blue">{selectedIds.length}</Tag>
                                  <Space wrap size={6}>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      loading={bulkMut.isPending}
                                      onClick={() =>
                                        void bulkMut.mutateAsync({
                                          action: 'enable',
                                          ids: selectedIds,
                                        })
                                      }
                                    >
                                      {t('enabled')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      loading={bulkMut.isPending}
                                      onClick={() =>
                                        void bulkMut.mutateAsync({
                                          action: 'disable',
                                          ids: selectedIds,
                                        })
                                      }
                                    >
                                      {t('disabled')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      icon={<ThunderboltOutlined aria-hidden />}
                                      loading={bulkMut.isPending}
                                      onClick={() =>
                                        void bulkMut.mutateAsync({
                                          action: 'probe',
                                          ids: selectedIds,
                                        })
                                      }
                                    >
                                      {t('pages.nftForward.actions.probeNow')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      onClick={() => {
                                        setBatchGroupValue('');
                                        setGroupPromptOpen(true);
                                      }}
                                    >
                                      {t('pages.nftForward.actions.setGroup')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      onClick={() =>
                                        void bulkMut.mutateAsync({
                                          action: 'resetTraffic',
                                          ids: selectedIds,
                                        })
                                      }
                                    >
                                      {t('pages.nftForward.actions.resetTraffic')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      danger
                                      onClick={() => {
                                        modal.confirm({
                                          title: `${t('delete')} (${selectedIds.length})?`,
                                          okText: t('delete'),
                                          okType: 'danger',
                                          cancelText: t('cancel'),
                                          onOk: async () => {
                                            await bulkMut.mutateAsync({
                                              action: 'delete',
                                              ids: selectedIds,
                                            });
                                          },
                                        });
                                      }}
                                    >
                                      {t('delete')}
                                    </Button>
                                    <Button
                                      htmlType="button"
                                      size="small"
                                      type="link"
                                      onClick={() => setSelectedIds([])}
                                    >
                                      {t('pages.nftForward.actions.clearSelection')}
                                    </Button>
                                  </Space>
                                </div>
                              )}

                              {isMobile ? (
                                <div className="nft-mobile-cards">
                                  {filteredRules.length === 0 ? (
                                    <Empty
                                      image={Empty.PRESENTED_IMAGE_SIMPLE}
                                      description={t('noData')}
                                    />
                                  ) : (
                                    filteredRules.map((row) => {
                                      const fullIdx = rules.findIndex((item) => item.id === row.id);
                                      return (
                                        <div key={row.id} className="nft-mobile-card">
                                          <div className="nft-mobile-card-head">
                                            <Space size={6} wrap>
                                              <Switch
                                                size="small"
                                                checked={row.enabled}
                                                aria-label={`${t('enable')}: ${row.name}`}
                                                onChange={(val) =>
                                                  void toggleRuleMut.mutateAsync({
                                                    id: row.id,
                                                    enable: val,
                                                  })
                                                }
                                              />
                                              <Typography.Text strong>{row.name}</Typography.Text>
                                              {row.groupName && (
                                                <Tag color="geekblue">{row.groupName}</Tag>
                                              )}
                                            </Space>
                                            <Space size={2}>
                                              <Button
                                                htmlType="button"
                                                type="text"
                                                size="small"
                                                icon={<EditOutlined aria-hidden />}
                                                aria-label={`${t('pages.nftForward.actions.editRule')}: ${row.name}`}
                                                onClick={() => openEditModal(row)}
                                              />
                                              <Dropdown
                                                trigger={['click']}
                                                menu={{ items: rowMenuItems(row, fullIdx) }}
                                              >
                                                <Button
                                                  htmlType="button"
                                                  type="text"
                                                  size="small"
                                                  icon={<MoreOutlined aria-hidden />}
                                                  aria-label={`${t('more')}: ${row.name}`}
                                                />
                                              </Dropdown>
                                            </Space>
                                          </div>
                                          <div className="nft-mobile-grid">
                                            <div>
                                              <div className="nft-subtext">
                                                {t('pages.nftForward.columns.listen')}
                                              </div>
                                              <div className="nft-endpoint-mono">
                                                {row.protocol.toUpperCase()} :{row.listenPort}
                                              </div>
                                            </div>
                                            <div>{renderStatusCell(row)}</div>
                                            <div style={{ gridColumn: '1 / -1' }}>
                                              {renderTargetCell(row)}
                                            </div>
                                            <div>{renderHealthCell(row)}</div>
                                            <div>
                                              <div>
                                                ↑ {SizeFormatter.sizeFormat(row.upSpeedBps)}/s · ↓{' '}
                                                {SizeFormatter.sizeFormat(row.downSpeedBps)}/s
                                              </div>
                                              <div className="nft-subtext">
                                                {SizeFormatter.sizeFormat(
                                                  row.upBytes + row.downBytes,
                                                )}
                                              </div>
                                            </div>
                                          </div>
                                        </div>
                                      );
                                    })
                                  )}
                                </div>
                              ) : (
                                <div
                                  role="region"
                                  aria-label={t('pages.nftForward.tabs.rules')}
                                  className="nft-table-region"
                                >
                                  <Table<NftForwardRuleView>
                                    dataSource={filteredRules}
                                    columns={columns}
                                    rowKey="id"
                                    size="small"
                                    rowSelection={{
                                      selectedRowKeys: selectedIds,
                                      onChange: (rowKeys) =>
                                        setSelectedIds(rowKeys.map((k) => Number(k))),
                                    }}
                                    pagination={{ pageSize: 25, hideOnSinglePage: true }}
                                    scroll={{ x: 'max-content' }}
                                    locale={{
                                      emptyText: (
                                        <Empty
                                          image={Empty.PRESENTED_IMAGE_SIMPLE}
                                          description={t('noData')}
                                        />
                                      ),
                                    }}
                                  />
                                </div>
                              )}
                            </Card>
                          ),
                        },
                        {
                          key: 'engine',
                          label: t('pages.nftForward.tabs.engine'),
                          children: (
                            <NftEngineTab
                              overview={overview}
                              savingConfig={configMut.isPending}
                              applyingSysctl={sysctlMut.isPending}
                              onSaveConfig={async (cfg: NftForwardConfig) => {
                                await configMut.mutateAsync(cfg);
                              }}
                              onEnableSysctl={async () => {
                                await sysctlMut.mutateAsync({
                                  ipv4Forward: true,
                                  ipv6Forward: true,
                                });
                              }}
                            />
                          ),
                        },
                        {
                          key: 'conntrack',
                          label: t('pages.nftForward.tabs.conntrack'),
                          children: (
                            <NftConntrackTab active={activeTab === 'conntrack'} rules={rules} />
                          ),
                        },
                        {
                          key: 'inspector',
                          label: t('pages.nftForward.tabs.inspector'),
                          children: (
                            <NftInspectorTab
                              active={activeTab === 'inspector'}
                              tableName={overview.config.nftTableName}
                              onCopied={() => messageApi.success(t('copied'))}
                              onDownloadScript={(script) => void handleDownloadNftScript(script)}
                            />
                          ),
                        },
                      ]}
                    />
                  </Col>
                </Row>
              )}
            </Spin>
          </Layout.Content>
        </Layout>

        <NftRuleModal
          open={ruleModalOpen}
          editingRule={editingRule}
          isClone={isCloneRule}
          nextOrder={rules.length + 1}
          groups={groups}
          interfaces={interfaces}
          saving={saveRuleMut.isPending}
          onCancel={() => setRuleModalOpen(false)}
          onSubmit={async (payload, editingId) => {
            const res = await saveRuleMut.mutateAsync({ payload, id: editingId });
            return Boolean(res?.success);
          }}
        />

        <NftQuickAddModal
          open={quickAddOpen}
          groups={groups}
          saving={quickAddMut.isPending}
          onCancel={() => setQuickAddOpen(false)}
          onSubmit={async (body) => {
            const res = await quickAddMut.mutateAsync(body);
            return Boolean(res?.success);
          }}
        />

        <NftImportModal
          open={importOpen}
          saving={importMut.isPending}
          onCancel={() => setImportOpen(false)}
          onParseError={(msg) => messageApi.error(msg)}
          onSubmit={async (body) => {
            const res = await importMut.mutateAsync(body);
            return Boolean(res?.success);
          }}
        />

        <Modal
          open={Boolean(snippetRule)}
          title={
            snippetRule ? `${t('pages.nftForward.actions.viewSnippet')} — ${snippetRule.name}` : ''
          }
          footer={
            <Space>
              <Button
                htmlType="button"
                icon={<CopyOutlined aria-hidden />}
                onClick={() => {
                  if (snippetRule?.nftSnippet) {
                    void ClipboardManager.copyText(snippetRule.nftSnippet).then((ok) => {
                      if (ok) messageApi.success(t('copied'));
                    });
                  }
                }}
              >
                {t('copy')}
              </Button>
              <Button htmlType="button" type="primary" onClick={() => setSnippetRule(null)}>
                {t('close')}
              </Button>
            </Space>
          }
          onCancel={() => setSnippetRule(null)}
        >
          <pre className="nft-code-block">{snippetRule?.nftSnippet || ''}</pre>
        </Modal>

        <Modal
          open={groupPromptOpen}
          title={t('pages.nftForward.actions.setGroup')}
          okText={t('save')}
          cancelText={t('cancel')}
          confirmLoading={bulkMut.isPending}
          onCancel={() => setGroupPromptOpen(false)}
          onOk={async () => {
            const res = await bulkMut.mutateAsync({
              action: 'setGroup',
              ids: selectedIds,
              groupName: batchGroupValue,
            });
            if (res?.success) setGroupPromptOpen(false);
          }}
        >
          <AutoComplete
            style={{ width: '100%' }}
            aria-label={t('pages.nftForward.form.groupName')}
            value={batchGroupValue}
            onChange={setBatchGroupValue}
            options={groups.map((g) => ({ value: g }))}
            placeholder={t('pages.nftForward.form.groupPlaceholder')}
          />
        </Modal>
      </Layout>
    </ConfigProvider>
  );
}
